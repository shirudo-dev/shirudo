/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/* Copyright Authors of Cilium */
/* Copyright (c) 2026 Authors of shirudo */

/*
 * Redirect calls of a function to one in a shared library the upatch
 * ships, from a uprobe at its entry, on x86-64. Adapted from tetragon's
 * bpf/process/uprobe_dyn.h and uprobe_dyn_x86.h, under their BSD-2-Clause
 * branch.
 *
 * The first call on a thread makes it load the library, the uprobe
 * taking it through hits at the probed address:
 *
 *	NONE		save the argument registers, find libc, map a page
 *			for the library's path, write the path to it, push a
 *			return frame that comes back to the probe and enter
 *			dlopen()
 *	DLOPEN_PENDING	read where the library loaded from the handle
 *			dlopen() returned, restore the arguments and enter
 *			its function
 *	RESOLVED	enter the function the last stage found
 *
 * A hit while dlopen() is pending at a stack other than the one the
 * frame returns to is a call from inside dlopen() or a library
 * constructor, or from a signal handler: it runs the original function.
 *
 * bpf_user_anon_mmap(), bpf_user_munmap() and bpf_copy_to_user() sleep,
 * so the program that calls func_replace() is a uprobe.multi.s: one link
 * and one consumer, where a uprobe has a perf event on every CPU.
 */

#ifndef FUNC_REPLACE_H
#define FUNC_REPLACE_H

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#define REPLACE_PATH_MAX	128
#define REPLACE_NAME_MAX	64

#define REPLACE_PAGE_SIZE	4096

#define PROT_READ	0x1
#define PROT_WRITE	0x2
#define RTLD_NOW	0x00002

/*
 * Set by shirudo build --replace-func: the library's installed path,
 * libc's file name, and the addresses of the function and of dlopen(),
 * each from where its file loads.
 */
const volatile char replace_so_path[REPLACE_PATH_MAX];
const volatile __u64 replace_libc_name[REPLACE_NAME_MAX / 8];
const volatile __u64 replace_sym_off;
const volatile __u64 replace_dlopen_off;

enum replace_stage {
	STAGE_NONE,
	STAGE_DLOPEN_PENDING,
	STAGE_RESOLVED,
};

enum replace_error {
	REPLACE_ERR_STORAGE,
	REPLACE_ERR_NO_LIBC,
	REPLACE_ERR_MMAP,
	REPLACE_ERR_DLOPEN,
	REPLACE_ERR_READ,
	REPLACE_ERR_WRITE,
	REPLACE_ERR_PENDING,
	REPLACE_ERR_MAX,
};

/* What a thread keeps across the hits of one resolution, and after it. */
struct replace_state {
	__u32	stage;		/* enum replace_stage */
	__u32	pad;
	__u64	exec_id;	/* task->self_exec_id the state is for */
	/*
	 * rdi, rsi, rdx, rcx, r8, r9, the arguments; r10, a static chain;
	 * rax, the vector register count of a variadic call
	 */
	__u64	regs[8];
	__u64	probe_ip;
	__u64	expected_sp;
	__u64	sym;		/* the function, where the library loaded */
	__u64	page;		/* the path's, while dlopen() runs */
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct replace_state);
} replace_states SEC(".maps");

/*
 * Why resolutions failed, which then leave the function as it is, and the
 * calls that ran it while dlopen() was pending.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, REPLACE_ERR_MAX);
	__type(key, __u32);
	__type(value, __u64);
} replace_errors SEC(".maps");

static __always_inline void replace_count(enum replace_error err)
{
	__u32 key = err;
	__u64 *count;

	count = bpf_map_lookup_elem(&replace_errors, &key);
	if (count)
		(*count)++;
}

static __always_inline void save_regs(struct pt_regs *ctx,
				      struct replace_state *st)
{
	st->regs[0] = ctx->di;
	st->regs[1] = ctx->si;
	st->regs[2] = ctx->dx;
	st->regs[3] = ctx->cx;
	st->regs[4] = ctx->r8;
	st->regs[5] = ctx->r9;
	st->regs[6] = ctx->r10;
	st->regs[7] = ctx->ax;
	st->probe_ip = ctx->ip;
	st->expected_sp = ctx->sp;
}

static __always_inline void restore_regs(struct pt_regs *ctx,
					 const struct replace_state *st)
{
	ctx->di = st->regs[0];
	ctx->si = st->regs[1];
	ctx->dx = st->regs[2];
	ctx->cx = st->regs[3];
	ctx->r8 = st->regs[4];
	ctx->r9 = st->regs[5];
	ctx->r10 = st->regs[6];
	ctx->ax = st->regs[7];
}

/*
 * A return address to the probe, so that the callee's ret brings the
 * thread back for the next stage. The callee is entered with sp % 16 ==
 * 8, as a call leaves it: dlopen() uses aligned vector stores on the
 * stack. Only the low 8 bytes hold the return address; the rest is
 * padding.
 */
static __always_inline int push_frame(struct pt_regs *ctx,
				      const struct replace_state *st)
{
	__u64 ret_ip = st->probe_ip;

	ctx->sp -= ctx->sp % 16 == 8 ? 16 : 8;
	return bpf_copy_to_user((void *)ctx->sp, &ret_ip, sizeof(ret_ip), 0);
}

/*
 * Back at the probe, the callee's ret popped 8 of the bytes push_frame()
 * reserved, leaving sp at expected_sp or 8 below it.
 */
static __always_inline bool at_expected_sp(const struct pt_regs *ctx,
					   const struct replace_state *st)
{
	return ctx->sp == st->expected_sp || ctx->sp == st->expected_sp - 8;
}

/* Leave the function as it is, for this call and every later one. */
static __always_inline void give_up(struct pt_regs *ctx,
				    struct replace_state *st,
				    enum replace_error err)
{
	restore_regs(ctx, st);
	ctx->sp = st->expected_sp;
	ctx->ip = st->probe_ip;
	st->sym = 0;
	st->stage = STAGE_RESOLVED;
	replace_count(err);
}

static __always_inline bool name_is(const __u64 *name,
				    const volatile __u64 *want)
{
	int i;

	for (i = 0; i < REPLACE_NAME_MAX / 8; i++)
		if (name[i] != want[i])
			return false;
	return true;
}

/* The start of the lowest mapping of the file named want, 0 for none. */
static __always_inline __u64 library_base(struct task_struct *task,
					  const volatile __u64 *want)
{
	struct vm_area_struct *vma;

	bpf_for_each(task_vma, vma, task, 0) {
		__u64 name[REPLACE_NAME_MAX / 8] = {};
		const unsigned char *p;

		p = BPF_CORE_READ(vma, vm_file, f_path.dentry, d_name.name);
		if (!p || bpf_probe_read_kernel_str(name, sizeof(name), p) <= 0)
			continue;
		if (name_is(name, want))
			return vma->vm_start;
	}
	return 0;
}

/* Enter dlopen() of the library whose path is written to page. */
static __always_inline void enter_dlopen(struct pt_regs *ctx,
					 struct replace_state *st, __u64 page,
					 __u64 libc)
{
	/* The rodata holds the path's NUL, and a fixed size passes the verifier. */
	if (bpf_copy_to_user((void *)page, (const void *)replace_so_path,
			     sizeof(replace_so_path), 0)) {
		bpf_user_munmap(page, REPLACE_PAGE_SIZE);
		give_up(ctx, st, REPLACE_ERR_WRITE);
		return;
	}
	if (push_frame(ctx, st)) {
		bpf_user_munmap(page, REPLACE_PAGE_SIZE);
		give_up(ctx, st, REPLACE_ERR_WRITE);
		return;
	}
	st->page = page;
	ctx->di = page;
	ctx->si = RTLD_NOW;
	ctx->ip = libc + replace_dlopen_off;
	st->stage = STAGE_DLOPEN_PENDING;
}

static __always_inline void start(struct pt_regs *ctx,
				  struct task_struct *task,
				  struct replace_state *st, __u64 exec_id)
{
	__u64 libc, page;

	st->exec_id = exec_id;
	save_regs(ctx, st);
	libc = library_base(task, replace_libc_name);
	if (!libc) {
		give_up(ctx, st, REPLACE_ERR_NO_LIBC);
		return;
	}
	page = bpf_user_anon_mmap(REPLACE_PAGE_SIZE, PROT_READ | PROT_WRITE);
	if ((long)page < 0 || !page) {
		give_up(ctx, st, REPLACE_ERR_MMAP);
		return;
	}
	enter_dlopen(ctx, st, page, libc);
}

static __always_inline void enter_replacement(struct pt_regs *ctx,
					      struct task_struct *task,
					      struct replace_state *st)
{
	__u64 base;

	bpf_user_munmap(st->page, REPLACE_PAGE_SIZE);
	if (!ctx->ax) {
		give_up(ctx, st, REPLACE_ERR_DLOPEN);
		return;
	}
	/*
	 * The handle is glibc's struct link_map, whose first member, l_addr,
	 * is the address the library's symbol values are relative to.
	 */
	if (bpf_copy_from_user(&base, sizeof(base), (const void *)ctx->ax)) {
		give_up(ctx, st, REPLACE_ERR_READ);
		return;
	}
	st->sym = base + replace_sym_off;
	restore_regs(ctx, st);
	ctx->sp = st->expected_sp;
	ctx->ip = st->sym;
	st->stage = STAGE_RESOLVED;
}

static __always_inline int func_replace(struct pt_regs *ctx)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct replace_state *st;
	__u64 exec_id;

	st = bpf_task_storage_get(&replace_states, task, NULL,
				  BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!st) {
		replace_count(REPLACE_ERR_STORAGE);
		return 0;
	}
	/* An exec maps libc and the library anew, elsewhere. */
	exec_id = BPF_CORE_READ(task, self_exec_id);
	if (st->exec_id != exec_id)
		st->stage = STAGE_NONE;

	switch (st->stage) {
	case STAGE_NONE:
		start(ctx, task, st, exec_id);
		break;
	case STAGE_DLOPEN_PENDING:
		if (at_expected_sp(ctx, st))
			enter_replacement(ctx, task, st);
		else
			replace_count(REPLACE_ERR_PENDING);
		break;
	case STAGE_RESOLVED:
		if (st->sym)
			ctx->ip = st->sym;
		break;
	}
	return 0;
}

#endif /* FUNC_REPLACE_H */

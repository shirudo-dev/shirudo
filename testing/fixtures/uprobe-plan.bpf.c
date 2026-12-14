// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "attach.h"

const struct attach_manifest uprobe_plan_attach SEC(".rodata") = {
	.magic = ATTACH_MANIFEST_MAGIC,
	.version = UPATCH_ATTACH_SCRIPT_VERSION,
	.language = UPATCH_ATTACH_LANG_LUA,
	.api_version = 1,
	.sources = { "uprobe-plan.lua" },
	.entrypoint = "attach",
};

/* A boot restore finds no file under /tmp, so its fixture names a directory of the root disk. */
#ifndef UPROBE_PLAN_DIR
#define UPROBE_PLAN_DIR "/tmp/shirudo-uprobe-plan/"
#endif

/*
 * The build of uprobe-target.c that the bundle ships: its build ID in
 * hex and the file offset of fooFunc, which the bundle's build passes in,
 * then the directory of the files the script reads.
 */
const volatile struct {
	__u32	foo_offset;
	char	build_id[129];
	char	dir[64];
} uprobe_plan_target = { UPROBE_PLAN_FOO_OFFSET, UPROBE_PLAN_BUILD_ID, UPROBE_PLAN_DIR };

enum {
	HIT_CALLS,
	HIT_COOKIE,
	HIT_RETURNS,
	NR_HITS,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NR_HITS);
	__type(key, __u32);
	__type(value, __u64);
} hits SEC(".maps");

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("uprobe")
int on_call(struct pt_regs *ctx)
{
	__u32 calls = HIT_CALLS, cookie = HIT_COOKIE;
	__u64 *value;

	value = bpf_map_lookup_elem(&hits, &calls);
	if (value)
		__sync_fetch_and_add(value, 1);
	value = bpf_map_lookup_elem(&hits, &cookie);
	if (value)
		*value = bpf_get_attach_cookie(ctx);
	return 0;
}

SEC("uretprobe")
int on_ret(struct pt_regs *ctx)
{
	__u32 returns = HIT_RETURNS;
	__u64 *value = bpf_map_lookup_elem(&hits, &returns);

	if (value)
		__sync_fetch_and_add(value, 1);
	return 0;
}

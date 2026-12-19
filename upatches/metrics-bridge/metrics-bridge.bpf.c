// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Counts the reports JVMs send through path lookups, each under the nonce
 * the first report of the JVM bound.
 */

#define BPF_NO_KFUNC_PROTOTYPES
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "decoder.h"
#include "misc.h"
#include "metric_path.h"

char _license[] SEC("license") = "Dual BSD/GPL";

#define EEXIST			17
#define PROT_EXEC		0x4
#define VM_EXEC			0x4ULL

#define METRIC_ENTRIES		512

enum metric_stat {
	METRIC_STAT_ACCEPTED,
	METRIC_STAT_REJECTED,
	METRIC_STAT_DROPPED,
	METRIC_STAT_UNAUTHORIZED,
	METRIC_STAT_MAX,
};

struct metric_val {
	__u64 value;
	__u64 events;
};

/*
 * A JVM's slot, from its mapping of libjvm.so: EMPTY until a report
 * binds the nonce in it, BINDING while that report writes it.
 */
enum jvm_state {
	JVM_EMPTY,
	JVM_BINDING,
	JVM_BOUND,
};

struct jvm_slot {
	__u32 state;
	char nonce[METRIC_NONCE_LEN];
};

const struct decoder_manifest metrics_decoder SEC(".rodata") = {
	.magic = DECODER_MANIFEST_MAGIC,
	.version = UPATCH_DECODER_VERSION,
	.language = UPATCH_DECODER_LANG_LUA,
	.api_version = 1,
	.input_format = UPATCH_DECODER_INPUT_MAP_V1,
	.export_signal = UPATCH_DECODER_EXPORT_METRIC,
	.upatch = "metrics-bridge",
	.map = "metrics",
	.source = "decoders/metrics.lua",
	.entrypoint = "decode",
};

const struct decoder_manifest metric_stats_decoder SEC(".rodata") = {
	.magic = DECODER_MANIFEST_MAGIC,
	.version = UPATCH_DECODER_VERSION,
	.language = UPATCH_DECODER_LANG_LUA,
	.api_version = 1,
	.input_format = UPATCH_DECODER_INPUT_MAP_V1,
	.export_signal = UPATCH_DECODER_EXPORT_METRIC,
	.upatch = "metrics-bridge",
	.map = "metric_stats",
	.source = "decoders/metric_stats.lua",
	.entrypoint = "decode",
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, METRIC_ENTRIES);
	__type(key, struct metric_key);
	__type(value, struct metric_val);
} metrics SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, METRIC_STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} metric_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct jvm_slot);
} jvm_slots SEC(".maps");

void bpf_rcu_read_lock(void) __ksym;
void bpf_rcu_read_unlock(void) __ksym;
int bpf_iter_task_new(struct bpf_iter_task *it, struct task_struct *task,
		      unsigned int flags) __ksym;
struct task_struct *bpf_iter_task_next(struct bpf_iter_task *it) __ksym;
void bpf_iter_task_destroy(struct bpf_iter_task *it) __ksym;
int bpf_iter_task_vma_new(struct bpf_iter_task_vma *it, struct task_struct *task,
			  __u64 addr) __ksym;
struct vm_area_struct *bpf_iter_task_vma_next(struct bpf_iter_task_vma *it) __ksym;
void bpf_iter_task_vma_destroy(struct bpf_iter_task_vma *it) __ksym;

/* Only the name pointer of struct filename is read, by CO-RE. */
struct filename___name {
	const char *name;
} __attribute__((preserve_access_index));

static __always_inline void metric_stat_add(__u32 stat)
{
	__u64 *count = bpf_map_lookup_elem(&metric_stats, &stat);

	if (count)
		__sync_fetch_and_add(count, 1);
}

static __always_inline bool is_libjvm(struct file *file)
{
	struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
	const unsigned char *name;
	char buf[9];

	if (!dentry || BPF_CORE_READ(dentry, d_name.len) != sizeof(buf))
		return false;
	name = BPF_CORE_READ(dentry, d_name.name);
	if (!name || bpf_probe_read_kernel(buf, sizeof(buf), name))
		return false;
	return !__builtin_memcmp(buf, "libjvm.so", sizeof(buf));
}

/* The loader maps each executable segment of libjvm.so: the first makes the slot. */
SEC("lsm/mmap_file")
int BPF_PROG(jvm_mmap_file, struct file *file, unsigned long reqprot,
	     unsigned long prot, unsigned long flags, int ret)
{
	struct task_struct *task;

	if (ret || !file || !(prot & PROT_EXEC) || !is_libjvm(file))
		return ret;
	task = bpf_get_current_task_btf();
	bpf_task_storage_get(&jvm_slots, task->group_leader, NULL,
			     BPF_LOCAL_STORAGE_GET_F_CREATE);
	return 0;
}

/* After de_thread(): the task that execs is the leader, and no JVM any more. */
SEC("lsm/bprm_committed_creds")
void BPF_PROG(jvm_exec, const struct linux_binprm *bprm)
{
	bpf_task_storage_delete(&jvm_slots, bpf_get_current_task_btf());
}

static __always_inline bool maps_libjvm(struct task_struct *p)
{
	struct bpf_iter_task_vma it;
	struct vm_area_struct *vma;
	struct file *file;
	bool found = false;

	bpf_iter_task_vma_new(&it, p, 0);
	while ((vma = bpf_iter_task_vma_next(&it))) {
		/* Read once: the verifier tracks the NULL check of one load only. */
		file = vma->vm_file;
		if ((vma->vm_flags & VM_EXEC) && file && is_libjvm(file)) {
			found = true;
			break;
		}
	}
	bpf_iter_task_vma_destroy(&it);
	return found;
}

/*
 * Runs once right after attachment: the JVMs that mapped libjvm.so before
 * get their slot, empty, so the next report each sends binds its nonce
 * again after a load of the upatch.
 */
SEC("syscall")
int shirudo_test__metrics_bridge(void *ctx)
{
	struct task_struct *p;

	bpf_rcu_read_lock();
	bpf_for_each(task, p, NULL, BPF_TASK_ITER_ALL_PROCS) {
		if (READ_ONCE(p->mm) && maps_libjvm(p))
			bpf_task_storage_get(&jvm_slots, p, NULL,
					     BPF_LOCAL_STORAGE_GET_F_CREATE);
	}
	bpf_rcu_read_unlock();
	return 0;
}

static __always_inline bool java_metric_allowed(const struct metric_key *key,
						__u64 n)
{
	const char *name = key->name;

	if (key->kind == METRIC_GAUGE)
		return n <= 1 && !__builtin_memcmp(name, "pqctls.mode_strict",
						   sizeof("pqctls.mode_strict"));
	if (n != 1)
		return false;
	return !__builtin_memcmp(name, "pqctls.agent_loaded", sizeof("pqctls.agent_loaded")) ||
	       !__builtin_memcmp(name, "pqctls.agent_attached", sizeof("pqctls.agent_attached")) ||
	       !__builtin_memcmp(name, "pqctls.bc_loaded", sizeof("pqctls.bc_loaded")) ||
	       !__builtin_memcmp(name, "pqctls.bc_load_failed", sizeof("pqctls.bc_load_failed")) ||
	       !__builtin_memcmp(name, "pqctls.sslcontexts", sizeof("pqctls.sslcontexts")) ||
	       !__builtin_memcmp(name, "pqctls.pin_rewrites", sizeof("pqctls.pin_rewrites"));
}

static __always_inline bool nonce_matches(const struct jvm_slot *slot,
					  const char *token)
{
	__u8 diff = 0;
	__u32 i;

#pragma clang loop unroll(disable)
	for (i = 0; i < METRIC_NONCE_LEN; i++)
		diff |= slot->nonce[i] ^ token[i];
	return !diff;
}

/*
 * The threads of a JVM report at once: the first to move the slot from
 * EMPTY writes its nonce, and publishes it with a release store of BOUND
 * that a report loads with acquire before it reads the nonce. A report
 * that finds the slot BINDING is refused rather than wait.
 */
static __always_inline bool jvm_nonce_holds(const char *token)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct jvm_slot *slot;
	__u32 i;

	slot = bpf_task_storage_get(&jvm_slots, task->group_leader, NULL, 0);
	if (!slot)
		return false;
	if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == JVM_BOUND)
		return nonce_matches(slot, token);
	if (__sync_val_compare_and_swap(&slot->state, JVM_EMPTY, JVM_BINDING) != JVM_EMPTY)
		return false;
#pragma clang loop unroll(disable)
	for (i = 0; i < METRIC_NONCE_LEN; i++)
		slot->nonce[i] = token[i];
	__atomic_store_n(&slot->state, JVM_BOUND, __ATOMIC_RELEASE);
	return true;
}

static __always_inline struct metric_val *metric_find(struct metric_key *key)
{
	struct metric_val zero = {};
	struct metric_val *val;
	int err;

	val = bpf_map_lookup_elem(&metrics, key);
	if (val)
		return val;
	err = bpf_map_update_elem(&metrics, key, &zero, BPF_NOEXIST);
	if (err && err != -EEXIST)
		return NULL;
	return bpf_map_lookup_elem(&metrics, key);
}

static __noinline void metric_report(const char *path, __u32 len)
{
	char token[METRIC_NONCE_LEN];
	struct metric_key key = {};
	struct metric_val *val;
	__u64 n;

	if (!metric_parse(path, len, &key, token, &n)) {
		metric_stat_add(METRIC_STAT_REJECTED);
		return;
	}
	if (!jvm_nonce_holds(token)) {
		metric_stat_add(METRIC_STAT_UNAUTHORIZED);
		return;
	}
	/* What the agent sends as it starts, to bind its nonce first. */
	if (key.kind == METRIC_COUNTER && n == 1 &&
	    !__builtin_memcmp(key.name, "agent.enroll", sizeof("agent.enroll")))
		return;
	if (!java_metric_allowed(&key, n)) {
		metric_stat_add(METRIC_STAT_UNAUTHORIZED);
		return;
	}
	key.cgroup = bpf_get_current_cgroup_id();
	val = metric_find(&key);
	if (!val) {
		metric_stat_add(METRIC_STAT_DROPPED);
		return;
	}
	if (key.kind == METRIC_COUNTER)
		__sync_fetch_and_add(&val->value, n);
	else
		__atomic_store_n(&val->value, n, __ATOMIC_RELAXED);
	__sync_fetch_and_add(&val->events, 1);
	metric_stat_add(METRIC_STAT_ACCEPTED);
}

SEC("fexit/getname_flags")
int BPF_PROG(metric_getname, const char *uname, int flags,
	     struct filename *result)
{
	char path[METRIC_PATH_LEN];
	const char *name;
	long len;

	name = BPF_CORE_READ((struct filename___name *)result, name);
	if (bpf_probe_read_kernel(path, METRIC_PREFIX_LEN, name))
		return 0;
	if (__builtin_memcmp(path, METRIC_PREFIX, METRIC_PREFIX_LEN))
		return 0;

	len = bpf_probe_read_kernel_str(path, sizeof(path), name);
	if (len < 0 || (__u32)len >= sizeof(path)) {
		metric_stat_add(METRIC_STAT_REJECTED);
		return 0;
	}
	metric_report(path, len);
	return 0;
}

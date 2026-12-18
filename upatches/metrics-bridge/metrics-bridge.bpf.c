// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Counts reports sent by Java shields through path lookups.
 */

#define BPF_NO_KFUNC_PROTOTYPES
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "decoder.h"
#include "metric_path.h"

char _license[] SEC("license") = "Dual BSD/GPL";

#define EEXIST			17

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
	__type(value, struct java_metrics_registration);
} java_metrics SEC(".maps");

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

static __always_inline struct java_metrics_registration *
java_metric_registration(const char *token)
{
	struct java_metrics_registration *registration;
	struct task_struct *task = bpf_get_current_task_btf();
	__u8 diff = 0;
	__u32 i;

	registration = bpf_task_storage_get(&java_metrics, task->group_leader, NULL, 0);
	if (!registration)
		return NULL;
#pragma clang loop unroll(disable)
	for (i = 0; i < JAVA_METRICS_NONCE_LEN; i++)
		diff |= registration->nonce[i] ^ token[i];
	return diff ? NULL : registration;
}

SEC("lsm/bprm_committed_creds")
void BPF_PROG(java_metrics_exec, const struct linux_binprm *bprm)
{
	bpf_task_storage_delete(&java_metrics, bpf_get_current_task_btf());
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
	struct java_metrics_registration *registration;
	char token[JAVA_METRICS_NONCE_LEN];
	struct metric_key key = {};
	struct metric_val *val;
	__u64 n;

	if (!metric_parse(path, len, &key, token, &n)) {
		metric_stat_add(METRIC_STAT_REJECTED);
		return;
	}
	registration = java_metric_registration(token);
	if (!registration) {
		metric_stat_add(METRIC_STAT_UNAUTHORIZED);
		return;
	}
	if (key.kind == METRIC_COUNTER && n == 1 &&
	    !__builtin_memcmp(key.name, "pqctls.enroll", sizeof("pqctls.enroll"))) {
		__atomic_store_n(&registration->received, 1, __ATOMIC_RELEASE);
		return;
	}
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

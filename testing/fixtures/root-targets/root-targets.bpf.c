// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "attach.h"
#include "policy.h"

#define POLICY_TARGET	0x100

const struct attach_manifest root_targets_attach SEC(".rodata") = {
	.magic = ATTACH_MANIFEST_MAGIC,
	.version = UPATCH_ATTACH_SCRIPT_VERSION,
	.language = UPATCH_ATTACH_LANG_LUA,
	.api_version = 1,
	.sources = { "root-targets.lua" },
	.entrypoint = "attach",
};

/* Entry 0 counts the calls, entry 1 those of a task the label marks. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} hits SEC(".maps");

char _license[] SEC("license") = "Dual BSD/GPL";

static __always_inline void count(__u32 key)
{
	__u64 *value = bpf_map_lookup_elem(&hits, &key);

	if (value)
		__sync_fetch_and_add(value, 1);
}

SEC("uprobe//usr/local/lib/shirudo-test/uprobe-target:fooFunc")
int probe_entry(struct pt_regs *ctx)
{
	struct task_policy *policy;

	count(0);
	policy = bpf_task_storage_get(&shirudo_task_policy,
				      bpf_get_current_task_btf(), NULL, 0);
	if (policy && (policy->active & POLICY_TARGET))
		count(1);
	return 0;
}

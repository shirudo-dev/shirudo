// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "attach.h"
#include "policy.h"

const struct attach_manifest attach_labels_attach SEC(".rodata") = {
	.magic = ATTACH_MANIFEST_MAGIC,
	.version = UPATCH_ATTACH_SCRIPT_VERSION,
	.language = UPATCH_ATTACH_LANG_LUA,
	.api_version = 1,
	.sources = { "attach-labels.lua" },
	.entrypoint = "attach",
};

#define EACCES	13
/* The bit the script gives the file named denied. */
#define DENIED	0x8

SEC("lsm.s/bprm_check_security")
int BPF_PROG(attach_labels_exec, struct linux_binprm *bprm, int ret)
{
	struct task_policy *policy;

	if (ret)
		return ret;
	policy = bpf_task_storage_get(&shirudo_task_policy,
				      bpf_get_current_task_btf(), NULL, 0);
	return policy && (policy->candidate & DENIED) ? -EACCES : 0;
}

char _license[] SEC("license") = "Dual BSD/GPL";

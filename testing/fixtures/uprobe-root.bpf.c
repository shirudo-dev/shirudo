// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("uprobe//usr/local/lib/shirudo-test-other/uprobe-target:fooFunc")
int probe_entry(struct pt_regs *ctx)
{
	return 0;
}

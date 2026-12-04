// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Watches the function of the test livepatch shirudo_klp_test_a that
 * answers a read of /proc/cmdline: built with --attach-module
 * shirudo_klp_test_a, each read the livepatch answers counts once at
 * entry and once at a return of 0.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "Dual BSD/GPL";

enum {
	ENTRY_CALLS,
	EXIT_OK,
	NR_SEEN,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NR_SEEN);
	__type(key, __u32);
	__type(value, __u64);
} seen SEC(".maps");

static __always_inline void count(__u32 slot)
{
	__u64 *value = bpf_map_lookup_elem(&seen, &slot);

	if (value)
		__sync_fetch_and_add(value, 1);
}

SEC("fentry/shirudo_klp_test_a_show")
int BPF_PROG(see_entry, struct seq_file *m)
{
	count(ENTRY_CALLS);
	return 0;
}

SEC("fexit/shirudo_klp_test_a_show")
int BPF_PROG(see_exit, struct seq_file *m, int ret)
{
	if (!ret)
		count(EXIT_OK);
	return 0;
}

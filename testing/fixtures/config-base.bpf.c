// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A base upatch with a slot for each config upatch, keyed by slot
 * number: it copies the mode of the config in slot 0 into config_seen.
 * Built with -DCONFIG_BASE_UPROBE it probes a file the bpm family's VM
 * does not have, for a tree to skip.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "config.h"

char _license[] SEC("license") = "Dual BSD/GPL";

struct config_inner {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct test_config);
	__uint(map_flags, BPF_F_RDONLY_PROG | BPF_F_MMAPABLE);
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 4);
	__type(key, __u32);
	__array(values, struct config_inner);
} config_slots SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} config_seen SEC(".maps");

#ifdef CONFIG_BASE_UPROBE
SEC("uprobe.multi//tmp/shirudo-test-uprobe-target:*Func")
int shirudo_test_config_base(struct pt_regs *ctx)
#else
SEC("fentry/do_nanosleep")
int BPF_PROG(shirudo_test_config_base)
#endif
{
	const struct test_config *cfg;
	__u32 zero = 0, *seen;
	void *inner;

	inner = bpf_map_lookup_elem(&config_slots, &zero);
	if (!inner)
		return 0;
	cfg = bpf_map_lookup_elem(inner, &zero);
	seen = bpf_map_lookup_elem(&config_seen, &zero);
	if (cfg && seen)
		*seen = cfg->mode;
	return 0;
}

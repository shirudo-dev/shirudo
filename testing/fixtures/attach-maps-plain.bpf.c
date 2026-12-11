// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "attach.h"

const struct attach_manifest attach_maps_plain_attach SEC(".rodata") = {
	.magic = ATTACH_MANIFEST_MAGIC,
	.version = UPATCH_ATTACH_SCRIPT_VERSION,
	.language = UPATCH_ATTACH_LANG_LUA,
	.api_version = 1,
	.sources = { "netdev.lua", "attach-maps-plain.lua" },
	.entrypoint = "attach",
};

/* The MTU of a device by its index, which the plan of the script writes. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__uint(map_flags, BPF_F_RDONLY_PROG);
	__type(key, __u32);
	__type(value, __u32);
} dev_mtu SEC(".maps");

SEC("fentry/do_nanosleep")
int BPF_PROG(mtu_sleep)
{
	__u32 ifindex = 1;

	bpf_map_lookup_elem(&dev_mtu, &ifindex);
	return 0;
}

char _license[] SEC("license") = "Dual BSD/GPL";

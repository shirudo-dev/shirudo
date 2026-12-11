// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "attach.h"

const struct attach_manifest attach_maps_attach SEC(".rodata") = {
	.magic = ATTACH_MANIFEST_MAGIC,
	.version = UPATCH_ATTACH_SCRIPT_VERSION,
	.language = UPATCH_ATTACH_LANG_LUA,
	.api_version = 1,
	.sources = { "netdev.lua", "attach-maps.lua" },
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

/* TCX_NEXT leaves the verdict to the programs after this one. */
SEC("tcx/ingress")
int mtu_in(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex;

	bpf_map_lookup_elem(&dev_mtu, &ifindex);
	return TCX_NEXT;
}

char _license[] SEC("license") = "Dual BSD/GPL";

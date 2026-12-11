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

/* A setting only the script reads: what the name of a device it selects starts with. */
const volatile char attach_maps_prefix[8] = "mapt";

/* The MTU of a device by its index, which the plan of the script writes. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__uint(map_flags, BPF_F_RDONLY_PROG);
	__type(key, __u32);
	__type(value, __u32);
} dev_mtu SEC(".maps");

/* The devices the plan selects, which it owns: one that is gone leaves the map. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__uint(map_flags, BPF_F_RDONLY_PROG);
	__type(key, __u32);
	__type(value, __u32);
} dev_seen SEC(".maps");

/* The packets of a device, which the program counts, so no plan can own the map. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} dev_hits SEC(".maps");

/* TCX_NEXT leaves the verdict to the programs after this one. */
SEC("tcx/ingress")
int mtu_in(struct __sk_buff *skb)
{
	__u32 ifindex = skb->ifindex;
	__u64 first = 1, *hits;

	bpf_map_lookup_elem(&dev_mtu, &ifindex);
	hits = bpf_map_lookup_elem(&dev_hits, &ifindex);
	if (!hits && bpf_map_update_elem(&dev_hits, &ifindex, &first, BPF_NOEXIST))
		hits = bpf_map_lookup_elem(&dev_hits, &ifindex);
	if (hits)
		__sync_fetch_and_add(hits, 1);
	return TCX_NEXT;
}

char _license[] SEC("license") = "Dual BSD/GPL";

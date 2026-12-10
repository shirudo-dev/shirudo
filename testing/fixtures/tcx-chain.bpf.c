// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "attach.h"

const struct attach_manifest tcx_chain_attach SEC(".rodata") = {
	.magic = ATTACH_MANIFEST_MAGIC,
	.version = UPATCH_ATTACH_SCRIPT_VERSION,
	.language = UPATCH_ATTACH_LANG_LUA,
	.api_version = 1,
	.sources = { "netdev.lua", "tcx-chain.lua" },
	.entrypoint = "attach",
};

/* TCX_NEXT leaves the verdict to the programs after this one. */
SEC("tcx/ingress")
int tcx_in(struct __sk_buff *skb)
{
	return TCX_NEXT;
}

SEC("tcx/egress")
int tcx_out(struct __sk_buff *skb)
{
	return TCX_NEXT;
}

char _license[] SEC("license") = "Dual BSD/GPL";

// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "attach.h"

/*
 * Built three times: shirudo-test-tcx-order-a runs tcx_in before the tcx
 * programs of shirudo-test-tcx-order-b, and with TCX_ORDER_B that one
 * runs its tcx_in before those of the first. No chain keeps both. With
 * TCX_ORDER_C, shirudo-test-tcx-order-c runs tcx_in before the programs
 * of shirudo-test-tcx-a, whose name sorts before its own.
 */
#if defined(TCX_ORDER_C)
#define TCX_ORDER_OTHER	"shirudo-test-tcx-a"
#elif defined(TCX_ORDER_B)
#define TCX_ORDER_OTHER	"shirudo-test-tcx-order-a"
#else
#define TCX_ORDER_OTHER	"shirudo-test-tcx-order-b"
#endif

const struct attach_manifest tcx_order_attach SEC(".rodata") = {
	.magic = ATTACH_MANIFEST_MAGIC,
	.version = UPATCH_ATTACH_SCRIPT_VERSION,
	.language = UPATCH_ATTACH_LANG_LUA,
	.api_version = 1,
	.sources = { "netdev.lua", "tcx-chain.lua" },
	.entrypoint = "attach",
};

const struct attach_order tcx_in_order SEC(".rodata") = {
	.magic = ATTACH_ORDER_MAGIC,
	.version = UPATCH_ATTACH_SCRIPT_VERSION,
	.program = "tcx_in",
	.before = { TCX_ORDER_OTHER },
};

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

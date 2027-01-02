/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The rules of app-sandbox: app-sandbox-policy.bpf.c carries them in its
 * .rodata, and app-sandbox.bpf.c reads them from the slot it fills.
 */
#ifndef SHIRUDO_APP_SANDBOX_H
#define SHIRUDO_APP_SANDBOX_H

#define SANDBOX_MAX		32
#define SANDBOX_NET_MAX		128
#define SANDBOX_FIM_MAX		64
#define SANDBOX_GLOB_MAX	32

#define SANDBOX_FIM_CREATE	0x1
#define SANDBOX_FIM_RENAME	0x2
#define SANDBOX_FIM_WRITE	0x4

/* gen_policy.py packs these structs byte for byte. */
struct sandbox_exec_rule {
	__u64	sandbox;
	__u64	allowed;
};

struct sandbox_net_rule {
	__u64	sandboxes;
	__u64	addr[2];
	__u64	mask[2];
};

struct sandbox_fim_rule {
	__u64	sandboxes;
	__u8	ops;
	__u8	prefix_len;
	__u8	suffix_len;
	__u8	wildcard;
	__u8	reserved[4];
	__u8	prefix[SANDBOX_GLOB_MAX];
	__u8	suffix[SANDBOX_GLOB_MAX];
};

struct sandbox_policy {
	__u64	sandboxes;
	__u64	exec_enforced;
	__u64	net_enforced;
	__u32	nr_exec;
	__u32	nr_net;
	__u32	nr_fim;
	__u32	reserved;
	struct sandbox_exec_rule	exec[SANDBOX_MAX];
	struct sandbox_net_rule		net[SANDBOX_NET_MAX];
	struct sandbox_fim_rule		fim[SANDBOX_FIM_MAX];
};

#endif /* SHIRUDO_APP_SANDBOX_H */

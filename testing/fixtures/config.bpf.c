// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A config upatch for config-base.bpf.c: its .rodata holds one
 * struct test_config, the value of the base's slot template.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "config.h"

char _license[] SEC("license") = "Dual BSD/GPL";

const volatile struct test_config config = {
	.mode	= 7,
	.limit	= 42,
};

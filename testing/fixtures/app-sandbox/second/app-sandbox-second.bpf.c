// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * app-sandbox-second: the rules of the second application of t9114, a
 * config upatch for slot 1 of the sandbox_slots of app-sandbox.
 * gen_policy.py writes sandbox_policy.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "../sandbox.h"

char _license[] SEC("license") = "Dual BSD/GPL";

const volatile struct sandbox_policy sandbox_policy = {};

// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * app-sandbox-policy: the rules of app-sandbox, a config upatch for slot 0
 * of its sandbox_slots. gen_policy.py writes sandbox_policy.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "../sandbox.h"

char _license[] SEC("license") = "Dual BSD/GPL";

const volatile struct sandbox_policy sandbox_policy = {};

// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
#![no_std]

bpf_progs::license!("Dual BSD/GPL");
bpf_progs::fentry!(do_nanosleep, fn shirudo_test_basic() {});

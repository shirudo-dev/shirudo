// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
#![no_std]

bpf_progs::license!("Dual BSD/GPL");
bpf_progs::maps! { static calls: Array<u64, 1>; }

bpf_progs::fentry!(do_nanosleep, fn count_nanosleep() {
    let _ = calls.fetch_add(0, 1);
});

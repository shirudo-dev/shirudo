// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
#![no_std]

bpf_progs::license!("Dual BSD/GPL");
bpf_progs::fentry!(vfs_fallocate, fn plain(_file: u64) {
    let _time = bpf_progs::helpers::ktime_get_ns();
});

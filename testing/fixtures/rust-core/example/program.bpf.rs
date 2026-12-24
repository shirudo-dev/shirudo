// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
#![no_std]

bpf_progs::license!("Dual BSD/GPL");
bpf_progs::maps! { static seen: Array<u64, 4>; }
include!(env!("BPF_KERNEL_TYPES"));

bpf_progs::fentry!(vfs_fallocate, fn see_entry(file: Option<bpf_progs::Kptr<file>>, _mode: i32, _off: u64, len: u64) {
    let Some(file) = file else { return };
    if len == 1_234_567 {
        if let (Some(inode), Some(_)) = (file.f_inode(), seen.get(0)) {
            let _ = seen.set(0, &inode.i_ino());
        }
        if let Some(flags) = file.try_get(file::f_flags) {
            let _ = seen.set(1, &(flags as u64));
        }
        let text = *b"rust\0";
        let _ = seen.set(2, &(unsafe { bpf_strlen(text.as_ptr()) } as u64));
        let _ = seen.set(3, &bpf_progs::helpers::ktime_get_ns());
    }
});

bpf_progs::lsm!(file_open, fn check_file(_file: Option<bpf_progs::Kptr<file>>) -> bpf_progs::Result<()> {
    Ok(())
});

bpf_progs::shield!();

const AF_UNIX: i32 = 1;
// No AF_UNIX socket takes this protocol, so no real caller is refused.
const PROBE_PROTOCOL: i32 = 0x5eed;

bpf_progs::lsm!(socket_create, fn refuse_probe(family: i32, _ty: i32, protocol: i32,
                                               _kern: i32) -> bpf_progs::Result {
    if family == AF_UNIX && protocol == PROBE_PROTOCOL {
        return shield_block(bpf_progs::Errno::EPERM);
    }
    Ok(())
});

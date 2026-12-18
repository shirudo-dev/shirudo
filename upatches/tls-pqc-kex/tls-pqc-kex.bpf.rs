// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// The x86-64 libssl build and offsets are the same as in tls-pqc-kex.bpf.c.
#![no_std]

use bpf_progs::helpers::current_task;
use bpf_progs::maps::{flags, map_flags, storage};
use bpf_progs::uprobe::UserAddr;
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};

bpf_progs::license!("Dual BSD/GPL");

const SSL_SECOP_VERSION: u32 = 9;
const SSL_SECOP_CURVE_SUPPORTED: u32 = 0x20004;
const SSL_SECOP_CURVE_SHARED: u32 = 0x20005;
const SSL_R_NO_SUITABLE_KEY_SHARE: u32 = 101;
const SSL_R_UNSUPPORTED_PROTOCOL: u32 = 258;
const TLS1_3_VERSION: u32 = 0x0304;
const KEX_OLD_TLS: u32 = 0x10000;
const POLICY_SERVERS: u64 = 0x1 | 0x4;
const SSL_CONNECTION_SERVER: u64 = 0x78;
const CALLBACK_RET: u64 = 0x8b;

#[repr(C)]
pub struct decoder_manifest {
    magic: u32,
    version: u16,
    language: u16,
    api_version: u16,
    input_format: u16,
    export_signal: u16,
    reserved: u16,
    upatch: [u8; 64],
    map: [u8; 16],
    source: [u8; 64],
    entrypoint: [u8; 32],
}
const fn text<const N: usize>(s: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < s.len() {
        out[i] = s[i];
        i += 1;
    }
    out
}
#[unsafe(no_mangle)]
#[unsafe(link_section = ".rodata")]
pub static kex_decoder: decoder_manifest = decoder_manifest {
    magic: 0x44434544,
    version: 1,
    language: 1,
    api_version: 1,
    input_format: 1,
    export_signal: 2,
    reserved: 0,
    upatch: text(b"tls-pqc-kex"),
    map: text(b"kex"),
    source: text(b"decoders/kex.lua"),
    entrypoint: text(b"decode"),
};

#[derive(Clone, Copy, bpf_progs::Pod)]
#[repr(C)]
pub struct kex_key {
    servers: u64,
    id: u32,
    reserved: u32,
}
#[derive(Clone, Copy, bpf_progs::Pod)]
#[repr(C)]
pub struct kex_count {
    passed: u64,
    blocked: u64,
}
#[derive(Clone, Copy, bpf_progs::Pod)]
#[repr(C)]
pub struct handshake {
    ssl: u64,
    refused: u16,
    passed: u8,
    old_tls: u8,
    pad: u32,
}
#[derive(Clone, Copy, bpf_progs::Pod)]
#[repr(C)]
pub struct task_policy {
    active: u64,
    candidate: u64,
}

bpf_progs::maps! {
    pub static kex: PerCpuHash<kex_key, kex_count, 128>;
    pub static handshakes: TaskStorage<handshake>;
    pub static shirudo_task_policy: TaskStorage<task_policy>;
    pub static shirudo_sock_policy: SkStorage<u64, { map_flags::CLONE }>;
}

fn task_servers() -> u64 {
    shirudo_task_policy
        .get_current(current_task(), 0)
        .map_or(0, |p| p.active & POLICY_SERVERS)
}
#[inline(always)]
fn lookup(key: &kex_key) -> *mut kex_count {
    let mut count = kex.get_ptr(key);
    if count.is_null() {
        let zero = core::hint::black_box(0u64);
        let _ = kex.set(
            key,
            &kex_count {
                passed: zero,
                blocked: zero,
            },
            flags::NOEXIST,
        );
        count = kex.get_ptr(key);
    }
    count
}
fn group_has_mlkem(group: u32) -> bool {
    matches!(group, 0x0200 | 0x0201 | 0x0202 | 0x11eb | 0x11ec | 0x11ed)
}

bpf_progs::uprobe_x86!(
    "/usr/lib/x86_64-linux-gnu/libssl.so.3:0x35920",
    fn refuse_classical(ctx: &mut X86Context) {
        let op = ctx.arg3() as u32;
        if op != SSL_SECOP_VERSION
            && op != SSL_SECOP_CURVE_SUPPORTED
            && op != SSL_SECOP_CURVE_SHARED
        {
            return;
        }
        let servers = task_servers();
        if servers == 0 {
            return;
        }
        let ssl = ctx.arg1();
        let hs = handshakes.get_current_ptr(current_task(), storage::GET_F_CREATE);
        let refuse;
        if op == SSL_SECOP_VERSION {
            refuse = ctx.arg5() as u32 != TLS1_3_VERSION;
            if !hs.is_null() {
                let server = UserAddr::new(ssl)
                    .wrapping_add(SSL_CONNECTION_SERVER)
                    .probe_read::<i32>()
                    .unwrap_or(0);
                // SAFETY: hs is task storage for this task, which alone uses it.
                unsafe {
                    write_volatile(addr_of_mut!((*hs).ssl), if server != 0 { ssl } else { 0 });
                    write_volatile(addr_of_mut!((*hs).refused), 0);
                    write_volatile(addr_of_mut!((*hs).passed), 0);
                    write_volatile(addr_of_mut!((*hs).old_tls), u8::from(refuse));
                }
            }
        } else {
            let id = UserAddr::new(ctx.arg6())
                .probe_read::<u16>()
                .map(u16::from_be)
                .unwrap_or(0) as u32;
            refuse = !group_has_mlkem(id);
            // SAFETY: hs is task storage for this task when non-null.
            unsafe {
                if !hs.is_null() && ssl != 0 && read_volatile(addr_of!((*hs).ssl)) == ssl {
                    if refuse {
                        if read_volatile(addr_of!((*hs).refused)) == 0 {
                            write_volatile(addr_of_mut!((*hs).refused), id as u16);
                        }
                    } else if read_volatile(addr_of!((*hs).passed)) == 0 {
                        write_volatile(addr_of_mut!((*hs).passed), 1);
                        let count = lookup(&kex_key {
                            servers,
                            id,
                            reserved: 0,
                        });
                        if !count.is_null() {
                            bpf_progs::atomic_fetch_add!(addr_of_mut!((*count).passed), 1);
                        }
                    }
                }
            }
        }
        if refuse {
            ctx.set_return(0);
            ctx.advance_ip(CALLBACK_RET);
        }
    }
);

bpf_progs::uprobe_x86!(
    "/usr/lib/x86_64-linux-gnu/libssl.so.3:0xbabc0",
    fn count_blocked(ctx: &mut X86Context) {
        let reason = ctx.arg3() as u32;
        if reason != SSL_R_NO_SUITABLE_KEY_SHARE && reason != SSL_R_UNSUPPORTED_PROTOCOL {
            return;
        }
        let hs = handshakes.get_current_ptr(current_task(), 0);
        let ssl = ctx.arg1();
        // SAFETY: hs is task storage for this task when non-null.
        unsafe {
            if hs.is_null() || ssl == 0 || read_volatile(addr_of!((*hs).ssl)) != ssl {
                return;
            }
            let refused = read_volatile(addr_of!((*hs).refused));
            let id = if reason == SSL_R_UNSUPPORTED_PROTOCOL
                && read_volatile(addr_of!((*hs).old_tls)) != 0
            {
                KEX_OLD_TLS
            } else if reason == SSL_R_NO_SUITABLE_KEY_SHARE
                && refused != 0
                && read_volatile(addr_of!((*hs).passed)) == 0
            {
                refused as u32
            } else {
                return;
            };
            let count = lookup(&kex_key {
                servers: task_servers(),
                id,
                reserved: 0,
            });
            if !count.is_null() {
                bpf_progs::atomic_fetch_add!(addr_of_mut!((*count).blocked), 1);
            }
        }
    }
);

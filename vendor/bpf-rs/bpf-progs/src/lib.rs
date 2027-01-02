// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Write Linux BPF programs in `no_std` Rust.
//!
//! The output is an ordinary BPF object (`.bpf.o`) that libbpf or
//! `bpftool` loads: programs in sections named after their attach point,
//! maps in `.maps` described through BTF, and a `license` section.
//!
//! ```ignore
//! #![no_std]
//! use bpf_progs::prelude::*;
//!
//! bpf_progs::license!("Dual BSD/GPL");
//! bpf_progs::maps! { static CALLS: Array<u64, 1>; }
//!
//! bpf_progs::fentry!(vfs_fallocate, fn on_fallocate(_file: Option<Kptr<()>>, _mode: i32,
//!                                             _off: i64, len: i64) {
//!     let _ = CALLS.set(0, &(len as u64));
//! });
//! ```
//!
//! Build with `-C panic=abort`, `-C debuginfo=2` (map BTF comes from debug
//! info) and fat LTO, so that the crate's code and `core` end up in one
//! module; see the repository README.

#![no_std]

extern crate self as bpf_progs;
pub use bpf_progs_derive::{Pod, ReadOnly, lsm, lsm_sleepable, lsm_void};

/// A read-only configuration type with generated field getters.
///
/// # Safety
///
/// Every bit pattern must be a valid value of the type and its fields,
/// including fields in nested structs. This permits an array getter to
/// form a reference after libbpf has populated the configuration bytes.
///
/// `#[derive(bpf_progs::ReadOnly)]` supports named fields on non-generic
/// `#[repr(C)]` structs. Integer fields are read with volatile loads.
/// Integer arrays have bounds-checked element getters; arrays of another
/// `ReadOnly` struct have bounds-checked getters returning a view.
///
/// ```
/// #[repr(C)]
/// #[derive(bpf_progs::ReadOnly)]
/// struct Rule { allowed: u64 }
/// #[repr(C)]
/// #[derive(bpf_progs::ReadOnly)]
/// struct Policy { count: u32, exec: [Rule; 1], bytes: [u8; 2] }
/// static POLICY: Policy = Policy { count: 1, exec: [Rule { allowed: 7 }], bytes: [3, 4] };
/// assert_eq!(POLICY.count(), 1);
/// assert_eq!(POLICY.exec(0).unwrap().allowed(), 7);
/// assert!(POLICY.exec(1).is_none());
/// assert_eq!(POLICY.bytes(1), Some(4));
/// assert_eq!(POLICY.bytes(2), None);
/// ```
pub unsafe trait ReadOnly {}

pub mod address;
pub mod atomic;
pub mod arena;
pub mod errno;
pub mod helpers;
pub mod hooks;
pub mod iter;
pub mod kernel;
pub mod kfunc;
pub mod maps;
pub mod prelude;
pub mod program;
pub mod uprobe;

#[doc(hidden)]
pub mod __private;

pub use errno::{Errno, Result};
pub use kernel::Kptr;
pub use maps::{Array, AtomicTaskStorage, PerCpuArray, Pod, SkStorage, TaskStorage};

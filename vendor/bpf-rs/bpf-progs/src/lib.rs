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
pub use bpf_progs_derive::Pod;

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
pub use maps::{Array, PerCpuArray, Pod, SkStorage, TaskStorage};

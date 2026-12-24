// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The count of the calls a shield refuses, as `bpf/lib/shield.h` keeps
//! it for a shield written in C.
//!
//! How often a program runs says how busy its hook is, not whether the
//! shield stopped anything. [`shield!`](crate::shield!) declares the map
//! `shirudo_shield`, an [`Array`](crate::Array) of one `u64`, and a
//! function `shield_block` that adds one to it and returns the error:
//!
//! ```ignore
//! bpf_progs::shield!();
//!
//! bpf_progs::lsm!(socket_create, fn af_alg(family: i32, _ty: i32, _protocol: i32,
//!                                          _kern: i32) -> bpf_progs::Result {
//!     if family == AF_ALG {
//!         return shield_block(bpf_progs::Errno::EPERM);
//!     }
//!     Ok(())
//! });
//! ```
//!
//! Call `shield_block` on each path that refuses and on no other, so that
//! the calls the shield lets through do not touch the map. A program that
//! sees the dangerous input and lets the call through counts it in a map
//! it declares itself: `shirudo upatch list` reports this one as the
//! calls the shield blocked.
//!
//! The map's name and shape are what `shirudo upatch list` reads, the
//! same as the C header's: do not declare another map named
//! `shirudo_shield`. Every program of the crate shares the one count.
//! The add is atomic, so runs on several CPUs, or a softirq run that
//! comes in between a process run on one CPU, lose no count; it needs
//! the C shim that the build driver links, as
//! [`atomic`](crate::atomic) says.

/// Declares the `shirudo_shield` map and `shield_block`, which counts one
/// refused call and returns `Err(errno)`. Invoke it once, at the crate's
/// top level.
#[macro_export]
macro_rules! shield {
    () => {
        $crate::maps! { static shirudo_shield: Array<u64, 1>; }

        /// Counts one refused call in `shirudo_shield` and returns
        /// `Err(errno)`, the error the caller gets.
        #[allow(dead_code)]
        #[inline(always)]
        fn shield_block(errno: $crate::Errno) -> $crate::Result {
            let _ = shirudo_shield.fetch_add(0, 1u64);
            ::core::result::Result::Err(errno)
        }
    };
}

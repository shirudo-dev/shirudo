// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Kernel functions callable from BPF programs (kfuncs).
//!
//! [`kfunc!`](crate::kfunc!) declares kfuncs as `extern` functions:
//!
//! ```ignore
//! bpf_progs::kfunc! {
//!     fn bpf_strlen(s: *const u8) -> i32;
//! }
//!
//! let len = unsafe { bpf_strlen(b"rust\0".as_ptr()) };
//! ```
//!
//! libbpf resolves a kfunc against the running kernel's BTF when it loads
//! the program, so the object must describe each kfunc it calls in BTF, as
//! an `extern` function in a `.ksyms` section. The build driver generates
//! that declaration in a C shim from the record the macro emits, and says
//! so with `--cfg bpf_c_shim` (see [`__private`](crate::__private)). Using
//! `kfunc!` without it fails to compile.
//!
//! The prototype must match the kernel's: libbpf refuses to load a program
//! whose declaration does not. The interim record format supports `i32`,
//! `u32`, `i64` and `u64` and `*const u8` (C `const char *`) as argument
//! and return types, and no `void` return. Calling a kfunc is `unsafe`;
//! the verifier checks the arguments, and the program must have a
//! GPL-compatible license.

/// Declares kfuncs.
///
/// ```ignore
/// bpf_progs::kfunc! {
///     fn bpf_strlen(s: *const u8) -> i32;
/// }
/// ```
///
/// Each declaration becomes an `unsafe extern "C"` function of the same
/// name and visibility. See the [module documentation](mod@crate::kfunc) for
/// the types it may use.
#[macro_export]
macro_rules! kfunc {
    ($($(#[$meta:meta])* $vis:vis fn $name:ident ($($arg:ident : $aty:ty),* $(,)?)
       -> $ret:ty;)+) => {
        $crate::__c_shim_required!("kfunc!");
        $(
            unsafe extern "C" {
                $(#[$meta])*
                $vis fn $name($($arg: $aty),*) -> $ret;
            }
            const _: () = {
                let _ = $crate::__private::kfunc_type(::core::stringify!($ret));
                $(let _ = $crate::__private::kfunc_type(::core::stringify!($aty));)*
            };
            $crate::__core_record!(
                "BPF_CORE_KFUNC_V1",
                ::core::stringify!($name),
                $crate::__private::kfunc_type(::core::stringify!($ret)),
                $($crate::__private::kfunc_type(::core::stringify!($aty)),)*
                "",
            );
        )+
    };
}

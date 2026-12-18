// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Programs attached to kernel functions, LSM hooks and BTF tracepoints.
//!
//! Each macro defines one program. It names the section after the attach
//! point (`fentry/<function>`, `fexit/<function>`, `lsm/<hook>`,
//! `tp_btf/<tracepoint>`), so libbpf attaches it without further
//! configuration, and decodes the parameters from the program context.
//!
//! For these program types the context is an array of 64-bit slots, one
//! per argument of the kernel function, in order. Each parameter is
//! decoded from its slot through [`FromCtx`], implemented for integers,
//! `bool`, raw pointers and `Option<Kptr<T>>`. Arguments wider than 64 bits (structs
//! passed by value) are not supported.
//!
//! The parameters must follow the attach target's prototype, in order and
//! with the same types: the macros cannot check them, and a parameter in
//! the wrong place decodes another argument's slot. The verifier only
//! checks that the slots read exist and that pointers are used as the BTF
//! types allow. A program may declare fewer parameters than the target
//! has with `fentry!`, `lsm!` and `tp_btf!`, and the trailing arguments
//! are then ignored. `fexit!` must declare every argument, because the
//! return value comes in the slot after the last one.
//!
//! | Macro | Body returns | Program returns |
//! |---|---|---|
//! | [`fentry!`](crate::fentry) | `()` | 0 |
//! | [`fexit!`](crate::fexit) | `()` | 0 |
//! | [`tp_btf!`](crate::tp_btf) | `()` | 0 |
//! | [`lsm!`](crate::lsm) | [`Result`](crate::Result) | 0, or `-errno` |
//! | [`lsm_sleepable!`](crate::lsm_sleepable) | [`Result`](crate::Result) | 0, or `-errno` |
//!
//! The verifier accepts only 0 from `fentry` and `fexit` programs, and the
//! kernel ignores what a `tp_btf` program returns, so their bodies return
//! nothing. The verifier checks all 64 bits of the returned register
//! against the range the program type allows, so an LSM program returns
//! `-errno` sign-extended to 64 bits.

use crate::kernel::Kptr;

/// A type a hook parameter can be decoded into from its context slot.
pub trait FromCtx: Sized {
    /// Decodes the value from its 64-bit context slot.
    ///
    /// # Safety
    ///
    /// The slot must hold a kernel argument of this type, as the hook's
    /// BTF prototype declares it.
    unsafe fn from_ctx(slot: u64) -> Self;
}

macro_rules! from_ctx_int {
    ($($t:ty),*) => {$(
        impl FromCtx for $t {
            /// Takes the low bits of the slot, as C does for an argument of
            /// this width.
            #[inline(always)]
            unsafe fn from_ctx(slot: u64) -> Self {
                slot as $t
            }
        }
    )*};
}

from_ctx_int!(u8, u16, u32, u64, usize, i8, i16, i32, i64, isize);

impl FromCtx for bool {
    #[inline(always)]
    unsafe fn from_ctx(slot: u64) -> Self {
        slot as u8 != 0
    }
}

impl<T> FromCtx for *const T {
    #[inline(always)]
    unsafe fn from_ctx(slot: u64) -> Self {
        slot as usize as *const T
    }
}

impl<T> FromCtx for *mut T {
    #[inline(always)]
    unsafe fn from_ctx(slot: u64) -> Self {
        slot as usize as *mut T
    }
}

impl<T> FromCtx for Option<Kptr<'_, T>> {
    #[inline(always)]
    unsafe fn from_ctx(slot: u64) -> Self {
        if slot == 0 {
            None
        } else {
            // SAFETY: the slot is non-null and the caller guarantees that
            // it holds a kernel pointer to `T` valid for the invocation.
            Some(unsafe { Kptr::from_raw(slot as usize as *const T) })
        }
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __hook {
    (
        $section:expr,
        $(#[$meta:meta])*
        $name:ident ($($arg:ident : $ty:ty),*) -> $ret:ty $body:block
        => |$call:ident| $wrap:expr
    ) => {
        $(#[$meta])*
        ///
        /// # Safety
        ///
        /// Called by the kernel with the program context.
        #[unsafe(no_mangle)]
        #[unsafe(link_section = $section)]
        pub unsafe extern "C" fn $name(#[allow(unused_variables)] ctx: *const u64) -> i64 {
            #[inline(always)]
            fn __body($($arg: $ty),*) -> $ret $body

            #[allow(unused_mut, unused_variables)]
            let mut __slot: usize = 0;
            #[allow(unused_mut, unused_assignments)]
            let mut $call = || {
                __body($({
                    let __index = __slot;
                    __slot += 1;
                    // SAFETY: the kernel passes the arguments of the attach
                    // point in order, one per slot.
                    unsafe { $crate::__private::ctx_arg::<$ty>(ctx, __index) }
                }),*)
            };
            $wrap
        }
    };
}

/// Defines an `fentry` program, run on entry to a kernel function.
///
/// The parameters are the function's arguments. The body returns
/// nothing; the program returns 0, the only value the verifier accepts.
///
/// ```ignore
/// bpf_progs::fentry!(vfs_fallocate, fn on_entry(file: Option<Kptr<file>>, mode: i32,
///                                         offset: i64, len: i64) {
/// });
/// ```
#[macro_export]
macro_rules! fentry {
    ($target:ident, $(#[$meta:meta])* fn $name:ident ($($arg:ident : $ty:ty),* $(,)?)
     $body:block) => {
        $crate::__hook!(
            ::core::concat!("fentry/", ::core::stringify!($target)),
            $(#[$meta])* $name ($($arg: $ty),*) -> () $body
            => |call| {
                call();
                0
            }
        );
    };
}

/// Defines an `fexit` program, run when a kernel function returns.
///
/// The parameters are the function's arguments followed by one more that
/// receives its return value. The body returns nothing; the program
/// returns 0, the only value the verifier accepts.
///
/// ```ignore
/// bpf_progs::fexit!(vfs_fallocate, fn on_exit(file: Option<Kptr<file>>, mode: i32,
///                                       offset: i64, len: i64, ret: i32) {
/// });
/// ```
#[macro_export]
macro_rules! fexit {
    ($target:ident, $(#[$meta:meta])* fn $name:ident ($($arg:ident : $ty:ty),* $(,)?)
     $body:block) => {
        $crate::__hook!(
            ::core::concat!("fexit/", ::core::stringify!($target)),
            $(#[$meta])* $name ($($arg: $ty),*) -> () $body
            => |call| {
                call();
                0
            }
        );
    };
}

/// Defines a `tp_btf` program, run at a BTF-typed tracepoint.
///
/// The parameters are the tracepoint's arguments (its `TP_PROTO`). The
/// body returns nothing; the program returns 0, and the kernel ignores the
/// value.
///
/// ```ignore
/// bpf_progs::tp_btf!(sched_process_exec, fn on_exec(task: Option<Kptr<task_struct>>,
///                                             old_pid: i32,
///                                             bprm: Option<Kptr<linux_binprm>>) {
/// });
/// ```
#[macro_export]
macro_rules! tp_btf {
    ($target:ident, $(#[$meta:meta])* fn $name:ident ($($arg:ident : $ty:ty),* $(,)?)
     $body:block) => {
        $crate::__hook!(
            ::core::concat!("tp_btf/", ::core::stringify!($target)),
            $(#[$meta])* $name ($($arg: $ty),*) -> () $body
            => |call| {
                call();
                0
            }
        );
    };
}

/// Defines a BPF LSM program, run at an LSM hook.
///
/// The parameters are the hook's arguments. The body returns
/// [`Result`](crate::Result): `Ok(())` lets the operation continue and
/// `Err(e)` denies it with `-e`.
///
/// The body runs only while every earlier BPF LSM program on the hook has
/// returned 0: the kernel's trampoline skips the remaining programs once
/// one returns non-zero, so the body need not check an earlier result.
///
/// The hook must return `int` with 0 or `-errno`. Hooks returning `void`
/// are not supported, nor are the hooks whose result is 0 or 1
/// (`inode_xattr_skipcap`, `xfrm_state_pol_flow_match`,
/// `audit_rule_known`), which `Result` cannot express: the verifier refuses
/// a negative return from them.
///
/// ```ignore
/// bpf_progs::lsm!(socket_create, fn deny_packet(family: i32, ty: i32, protocol: i32,
///                                         kern: i32) -> bpf_progs::Result {
///     if family == 17 { Err(EPERM) } else { Ok(()) }
/// });
/// ```
#[macro_export]
macro_rules! lsm {
    ($target:ident, $(#[$meta:meta])* fn $name:ident ($($arg:ident : $ty:ty),* $(,)?)
     -> $ret:ty $body:block) => {
        $crate::__hook!(
            ::core::concat!("lsm/", ::core::stringify!($target)),
            $(#[$meta])* $name ($($arg: $ty),*) -> $ret $body
            => |call| $crate::__private::ret_lsm(call())
        );
    };
}

/// Defines a sleepable BPF LSM program (`lsm.s/<hook>`).
///
/// The same as [`lsm!`](crate::lsm), for hooks the kernel lets sleep, such
/// as `bprm_check_security` and `file_open`. A sleepable program may call
/// kfuncs and helpers that sleep (`bpf_get_file_xattr`,
/// `bpf_copy_from_user`); the verifier refuses one attached to a hook
/// that is not in the kernel's sleepable set.
#[macro_export]
macro_rules! lsm_sleepable {
    ($target:ident, $(#[$meta:meta])* fn $name:ident ($($arg:ident : $ty:ty),* $(,)?)
     -> $ret:ty $body:block) => {
        $crate::__hook!(
            ::core::concat!("lsm.s/", ::core::stringify!($target)),
            $(#[$meta])* $name ($($arg: $ty),*) -> $ret $body
            => |call| $crate::__private::ret_lsm(call())
        );
    };
}

#[cfg(test)]
mod tests {
    use crate::errno::EPERM;

    crate::lsm_sleepable!(test_hook, fn deny_one(arg: i32) -> crate::Result {
        if arg == 1 { Err(EPERM) } else { Ok(()) }
    });

    #[test]
    fn nullable_kernel_context_pointer() {
        use super::FromCtx;
        let value = 42u32;
        // SAFETY: zero is a null kernel pointer; the non-null slot has the
        // type and lifetime expected by the conversion.
        unsafe {
            assert!(Option::<crate::Kptr<'_, u32>>::from_ctx(0).is_none());
            let ptr = Option::<crate::Kptr<'_, u32>>::from_ctx(
                (&raw const value) as usize as u64,
            ).unwrap();
            assert_eq!(ptr.as_ptr(), &raw const value);
        }
    }

    #[test]
    fn sleepable_lsm_returns_zero_or_negative_errno() {
        let deny = [1u64];
        let allow = [2u64];
        // SAFETY: a context of one slot, as the program declares.
        unsafe {
            assert_eq!(deny_one(deny.as_ptr()), -1);
            assert_eq!(deny_one(allow.as_ptr()), 0);
        }
    }
}

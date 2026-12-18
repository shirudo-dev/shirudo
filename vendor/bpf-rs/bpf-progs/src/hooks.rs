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
//! `bool`, raw pointers and `Option<Kptr<T>>`. Arguments wider than 64 bits
//! (structs passed by value) are not supported.
//!
//! Tracing parameters must follow the attach target's prototype in order
//! and with the same types. `fentry!` and `tp_btf!` may omit trailing
//! arguments. `fexit!` must declare every argument because the return value
//! comes in the slot after the last one. LSM macros select named arguments
//! from a generated hook table. The verifier checks the slots and pointer
//! types; callers must use the argument types of the hook prototype.
//!
//! | Macro | Body returns | Program returns |
//! |---|---|---|
//! | [`fentry!`](crate::fentry) | `()` | 0 |
//! | [`fexit!`](crate::fexit) | `()` | 0 |
//! | [`tp_btf!`](crate::tp_btf) | `()` | 0 |
//! | [`lsm!`](crate::lsm) | [`Result`](crate::Result) | 0, or `-errno` |
//! | [`lsm_sleepable!`](crate::lsm_sleepable) | [`Result`](crate::Result) | 0, or `-errno` |
//! | [`lsm_void!`](crate::lsm_void) | `()` | 0 |
//!
//! The verifier accepts only 0 from `fentry` and `fexit` programs, and the
//! kernel ignores what a `tp_btf` program returns, so their bodies return
//! nothing. The verifier checks all 64 bits of the returned register
//! against the range the program type allows, so an LSM program returns
//! `-errno` sign-extended to 64 bits.

//! A named argument must occur in the selected kernel's hook table.
//! A missing previous result or an unknown argument is a compile error.
//!
//! ```compile_fail
//! use bpf_progs::Result;
//! bpf_progs::lsm!(file_open, fn missing_prev() -> Result { Ok(()) });
//! ```
//!
//! ```compile_fail
//! use bpf_progs::Result;
//! bpf_progs::lsm!(file_open, fn bad_name(missing: u64, prev: Result) -> Result { prev });
//! ```
//!
//! ```compile_fail
//! use bpf_progs::Result;
//! bpf_progs::lsm!(unknown_hook, fn bad_hook(prev: Result) -> Result { prev });
//! ```
//!
//! ```compile_fail
//! bpf_progs::lsm_void!(file_open, fn wrong_kind() {});
//! ```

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

#[cfg(test)]
mod tests {
    use crate::errno::EPERM;

    crate::lsm_sleepable!(file_open, fn check_file(prev: crate::Result) -> bpf_progs::Result {
        prev?;
        Ok(())
    });

    crate::lsm!(socket_create, fn indexed_lsm(family: i32, prev: crate::Result) -> bpf_progs::Result {
        prev?;
        if family == 7 { Err(EPERM) } else { Ok(()) }
    });

    crate::lsm_void!(bprm_committed_creds, fn void_lsm() {});

    #[test]
    fn named_lsm_reads_selected_slots_and_preserves_return() {
        let mut ctx = [7u64, 10, 20, 30, 0];
        // SAFETY: the array supplies all slots the declarations read.
        unsafe {
            assert_eq!(indexed_lsm(ctx.as_ptr()), -1);
            ctx[0] = 8;
            assert_eq!(indexed_lsm(ctx.as_ptr()), 0);
            ctx[4] = (-13i64) as u64;
            assert_eq!(indexed_lsm(ctx.as_ptr()), -13);
            ctx[4] = 1;
            assert_eq!(indexed_lsm(ctx.as_ptr()), -22);
            ctx[4] = (-4096i64) as u64;
            assert_eq!(indexed_lsm(ctx.as_ptr()), -22);
            ctx[1] = (-7i64) as u64;
            assert_eq!(check_file(ctx.as_ptr()), -7);
            assert_eq!(void_lsm(ctx.as_ptr()), 0);
        }
    }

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


}

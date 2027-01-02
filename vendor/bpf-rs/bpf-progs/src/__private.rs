// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Glue for the crate's macros. Not public API: names and signatures here
//! change without notice.
//!
//! # CO-RE backends and the C shim
//!
//! Kernel field reads go through a CO-RE backend that the build driver
//! selects with `--cfg`, never program code:
//!
//! - `bpf_core_shim`: the interim backend. Each read calls an extern
//!   function (`__bpf_read_T_F`, `__bpf_exists_T_F`) that a C file
//!   defines, which the driver compiles with Clang, which emits the CO-RE
//!   relocations.
//! - `bpf_core_native`: reserved for rustc's own CO-RE support. Not
//!   implemented: [`__core_backend!`](crate::__core_backend) stops the
//!   build.
//!
//! kfuncs and atomics need the C shim whichever backend reads fields:
//! `bpf_c_shim` says that the driver links a C file with the kfunc
//! declarations and the atomic functions (`__bpf_atomic_fetch_add_u64`),
//! in both passes. Its name appears only in [`__c_shim!`](crate::__c_shim)
//! and [`__c_shim_missing!`](crate::__c_shim_missing).
//!
//! The driver compiles the program twice. The probe pass adds
//! `bpf_core_probe`, and the macros then emit records in `.bpf.core`
//! sections that tell the driver which functions and kfunc declarations
//! to generate; the clean pass leaves them out. The driver links the C
//! file's bitcode before the program's. The record format is the
//! driver's contract with this crate.
//!
//! The `cfg`s are evaluated where a macro expands, in the program crate.
//! The driver may compile this crate once, without them, so nothing in
//! this crate's own items depends on them.
//!
//! This file is the only place that knows the backends and the shim: the
//! public macros go through [`__core_backend!`](crate::__core_backend),
//! [`__core_read!`](crate::__core_read),
//! [`__core_exists!`](crate::__core_exists),
//! [`__core_record!`](crate::__core_record),
//! [`__c_shim_required!`](crate::__c_shim_required) and
//! [`__core_atomic_use!`](crate::__core_atomic_use).

use crate::errno::Errno;

/// Fails the build unless exactly one usable CO-RE backend is selected.
/// `$what` names the macro that needs it, for the message.
#[doc(hidden)]
#[macro_export]
macro_rules! __core_backend {
    ($what:literal) => {
        #[cfg(all(bpf_core_shim, bpf_core_native))]
        ::core::compile_error!(::core::concat!(
            $what,
            ": --cfg bpf_core_shim and --cfg bpf_core_native are both set; \
             the build driver must select one CO-RE backend"
        ));
        #[cfg(not(any(bpf_core_shim, bpf_core_native)))]
        ::core::compile_error!(::core::concat!(
            $what,
            " needs a CO-RE backend: build with a driver that sets \
             --cfg bpf_core_shim"
        ));
        // The native backend. Its reads will use rustc's CO-RE support once
        // it exists; until then selecting it is an error.
        #[cfg(all(bpf_core_native, not(bpf_core_shim)))]
        ::core::compile_error!(::core::concat!(
            $what,
            ": the bpf_core_native backend is not implemented yet"
        ));
    };
}

/// Whether the driver links the C shim with the kfunc declarations and
/// atomic functions: a `bool` constant expression.
#[doc(hidden)]
#[macro_export]
macro_rules! __c_shim {
    () => {
        ::core::cfg!(bpf_c_shim)
    };
}

/// The message for `$what` used without the C shim.
#[doc(hidden)]
#[macro_export]
macro_rules! __c_shim_missing {
    ($what:literal) => {
        ::core::concat!(
            $what,
            " needs the C shim: build with a driver that sets --cfg bpf_c_shim"
        )
    };
}

/// Fails the build unless the driver links the C shim. `$what` names the
/// macro that needs it, for the message.
#[doc(hidden)]
#[macro_export]
macro_rules! __c_shim_required {
    ($what:literal) => {
        const _: () = ::core::assert!($crate::__c_shim!(), $crate::__c_shim_missing!($what));
    };
}

/// The function that reads field `$field` of kernel type `$ty`, returning
/// `$ret`. Call it with a pointer to the object.
#[doc(hidden)]
#[macro_export]
macro_rules! __core_read {
    ($ty:ident, $field:ident, $ret:ty) => {
        $crate::__core_accessor!("__bpf_read_", $ty, $field, fn read() -> $ret)
    };
}

/// The function that tells whether the running kernel's `$ty` has field
/// `$field`: non-zero when it does.
#[doc(hidden)]
#[macro_export]
macro_rules! __core_exists {
    ($ty:ident, $field:ident) => {
        $crate::__core_accessor!("__bpf_exists_", $ty, $field, fn exists() -> i32)
    };
}

/// The shim's accessor `<$prefix><$ty>_<$field>`, as function `$name`
/// taking a pointer to the object.
#[doc(hidden)]
#[macro_export]
macro_rules! __core_accessor {
    ($prefix:literal, $ty:ident, $field:ident, fn $name:ident() -> $ret:ty) => {{
        #[cfg(bpf_core_shim)]
        unsafe extern "C" {
            #[link_name = ::core::concat!($prefix, ::core::stringify!($ty), "_", ::core::stringify!($field))]
            fn $name(ptr: *const ::core::ffi::c_void) -> $ret;
        }
        // Without the shim __core_backend! has already failed the build.
        #[cfg(not(bpf_core_shim))]
        #[allow(clippy::empty_loop)]
        unsafe fn $name(_: *const ::core::ffi::c_void) -> $ret {
            loop {}
        }
        $name
    }};
}

/// Emits a probe record in the probe pass: each part followed by a NUL,
/// in a retained `.bpf.core` section.
#[doc(hidden)]
#[macro_export]
macro_rules! __core_record {
    ($($part:expr),+ $(,)?) => {
        #[cfg(bpf_core_probe)]
        const _: () = {
            const PARTS: &[&str] = &[$($part),+];
            #[used]
            #[unsafe(link_section = ".bpf.core")]
            static RECORD: [u8; $crate::__private::record_len(PARTS)] =
                $crate::__private::record(PARTS);
        };
    };
}

/// Emits the field record for `$ty.$field` of record type `$fty`, and
/// fails the build when the record format has no such type.
#[doc(hidden)]
#[macro_export]
macro_rules! __core_field_record {
    ($ty:ident, $field:ident, $fty:expr) => {
        const _: () = ::core::assert!(
            $crate::__private::is_field_type($fty),
            "kernel_types! field types are u8, u16, u32, u64, i8, i16, i32, i64, Kptr<T>, Embed<T> and Addr"
        );
        $crate::__core_record!(
            "BPF_CORE_FIELD_V1",
            ::core::stringify!($ty),
            ::core::stringify!($field),
            $fty,
        );
    };
}

/// Records a use of the shim's atomic fetch-and-add. Expands to statements
/// for the body of a function generic over `$generic`, so that the record
/// is kept, and a missing shim reported, only when a program calls it.
#[doc(hidden)]
#[macro_export]
macro_rules! __core_atomic_use {
    ($generic:ty, $what:literal) => {
        const {
            // Mentioning the parameter defers the check until the function
            // is used.
            let _ = ::core::mem::size_of::<$generic>();
            ::core::assert!($crate::__c_shim!(), $crate::__c_shim_missing!($what));
        }
        // The probe pass's object only carries records, so the volatile
        // read that keeps this one alive is harmless there.
        #[cfg(bpf_core_probe)]
        {
            const PARTS: &[&str] = &["BPF_CORE_ATOMIC_V1", "fetch_add_u64"];
            #[unsafe(link_section = ".bpf.core")]
            static RECORD: [u8; $crate::__private::record_len(PARTS)] =
                $crate::__private::record(PARTS);
            // SAFETY: reads one byte of a static.
            let _ = unsafe { ::core::ptr::read_volatile(RECORD.as_ptr()) };
        }
    };
}

/// The length of a probe record: each part and its NUL.
pub const fn record_len(parts: &[&str]) -> usize {
    let mut len = 0;
    let mut i = 0;
    while i < parts.len() {
        len += parts[i].len() + 1;
        i += 1;
    }
    len
}

/// A probe record: each part followed by a NUL.
pub const fn record<const N: usize>(parts: &[&str]) -> [u8; N] {
    assert!(record_len(parts) == N);
    let mut out = [0u8; N];
    let mut at = 0;
    let mut i = 0;
    while i < parts.len() {
        let bytes = parts[i].as_bytes();
        let mut j = 0;
        while j < bytes.len() {
            assert!(bytes[j] != 0, "probe record parts must not contain NUL");
            out[at] = bytes[j];
            at += 1;
            j += 1;
        }
        at += 1;
        i += 1;
    }
    out
}

const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether `ty` is a field type of a field record: an integer type or
/// `ptr_` followed by a type name.
pub const fn is_field_type(ty: &str) -> bool {
    let b = ty.as_bytes();
    let ints: [&[u8]; 8] = [b"u8", b"u16", b"u32", b"u64", b"i8", b"i16", b"i32", b"i64"];
    let mut i = 0;
    while i < ints.len() {
        if bytes_eq(b, ints[i]) {
            return true;
        }
        i += 1;
    }
    if bytes_eq(b, b"addr") {
        return true;
    }
    (b.len() > 4 && b[0] == b'p' && b[1] == b't' && b[2] == b'r' && b[3] == b'_')
        || (b.len() > 6
            && b[0] == b'e'
            && b[1] == b'm'
            && b[2] == b'b'
            && b[3] == b'e'
            && b[4] == b'd'
            && b[5] == b'_')
}

/// The kfunc record spelling of a Rust type as `stringify!` gave it, which
/// keeps the spaces of the source. Fails the build for a type the record
/// format does not have. A raw pointer to a named type (`*const file`,
/// `*mut bpf_progs::bpf_dynptr`) passes through unchanged: the shim declares it
/// as a pointer to the kernel struct of the last path segment's name.
pub const fn kfunc_type(ty: &'static str) -> &'static str {
    const TYPES: [&str; 6] = ["i32", "u32", "i64", "u64", "*const u8", "()"];
    let b = ty.as_bytes();
    let mut t = 0;
    while t < TYPES.len() {
        if spaced_eq(b, TYPES[t].as_bytes()) {
            return TYPES[t];
        }
        t += 1;
    }
    if is_struct_ptr(b) || is_kptr(b) {
        return ty;
    }
    panic!("kfunc! types are i32, u32, i64, u64, *const u8 and pointers to kernel structs")
}

// The shim validates the enclosed kernel type name in the probe record.
const fn is_kptr(b: &[u8]) -> bool {
    let prefix = b"Kptr<";
    let mut i = 0;
    let mut p = 0;
    while i < b.len() && p < prefix.len() {
        if b[i] != b' ' {
            if b[i] != prefix[p] { return false; }
            p += 1;
        }
        i += 1;
    }
    if p != prefix.len() { return false; }
    let mut nonspace = 0;
    while i < b.len() && b[i] != b'>' {
        if b[i] != b' ' { nonspace += 1; }
        i += 1;
    }
    if nonspace == 0 || i == b.len() { return false; }
    i += 1;
    while i < b.len() {
        if b[i] != b' ' { return false; }
        i += 1;
    }
    true
}

/// Whether `a` and `b` are equal ignoring spaces.
const fn spaced_eq(a: &[u8], b: &[u8]) -> bool {
    let (mut i, mut j) = (0, 0);
    loop {
        while i < a.len() && a[i] == b' ' {
            i += 1;
        }
        while j < b.len() && b[j] == b' ' {
            j += 1;
        }
        if i == a.len() || j == b.len() {
            return i == a.len() && j == b.len();
        }
        if a[i] != b[j] {
            return false;
        }
        i += 1;
        j += 1;
    }
}

/// Whether `ty` is `*const` or `*mut` followed by a path of identifiers,
/// spaces aside.
const fn is_struct_ptr(ty: &[u8]) -> bool {
    let mut i = 0;
    while i < ty.len() && ty[i] == b' ' {
        i += 1;
    }
    if i == ty.len() || ty[i] != b'*' {
        return false;
    }
    i += 1;
    while i < ty.len() && ty[i] == b' ' {
        i += 1;
    }
    let rest = ty.len() - i;
    if rest > 5 && ty[i] == b'c' && ty[i + 1] == b'o' && ty[i + 2] == b'n' && ty[i + 3] == b's'
        && ty[i + 4] == b't'
    {
        i += 5;
    } else if rest > 3 && ty[i] == b'm' && ty[i + 1] == b'u' && ty[i + 2] == b't' {
        i += 3;
    } else {
        return false;
    }
    let mut ident = false;
    let mut any = false;
    let mut last = i;
    while i < ty.len() {
        let c = ty[i];
        if c.is_ascii_alphanumeric() || c == b'_' {
            if !ident && c.is_ascii_digit() {
                return false;
            }
            ident = true;
            any = true;
        } else if c == b' ' {
        } else if c == b':' {
            ident = false;
            last = i + 1;
        } else {
            return false;
        }
        i += 1;
    }
    any && !is_primitive(ty, last)
}

/// Whether the identifier from `at` on, spaces aside, names a Rust
/// primitive or C scalar rather than a kernel struct.
const fn is_primitive(ty: &[u8], mut at: usize) -> bool {
    const NAMES: [&[u8]; 14] = [
        b"u8", b"u16", b"u32", b"u64", b"i8", b"i16", b"i32", b"i64", b"usize", b"isize",
        b"c_void", b"c_char", b"c_int", b"c_long",
    ];
    while at < ty.len() && ty[at] == b' ' {
        at += 1;
    }
    let mut end = ty.len();
    while end > at && ty[end - 1] == b' ' {
        end -= 1;
    }
    let (_, tail) = ty.split_at(at);
    let (name, _) = tail.split_at(end - at);
    let mut n = 0;
    while n < NAMES.len() {
        if bytes_eq(name, NAMES[n]) {
            return true;
        }
        n += 1;
    }
    false
}

/// The shim's atomic fetch-and-add on a `u64`.
///
/// # Safety
///
/// `ptr` must point to a `u64` the program may write, such as a map value,
/// and the calling function must record the use with
/// [`__core_atomic_use!`](crate::__core_atomic_use).
#[inline(always)]
pub unsafe fn atomic_fetch_add_u64(ptr: *mut u64, value: u64) -> u64 {
    unsafe extern "C" {
        fn __bpf_atomic_fetch_add_u64(ptr: *mut u64, value: u64) -> u64;
    }
    // SAFETY: the shim's function performs one atomic add on `*ptr`.
    unsafe { __bpf_atomic_fetch_add_u64(ptr, value) }
}

/// Copies a string into a byte array of the same length, for statics whose
/// type must be an array (`license`).
#[inline(always)]
pub const fn str_bytes<const N: usize>(s: &str) -> [u8; N] {
    let bytes = s.as_bytes();
    assert!(bytes.len() == N);
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = bytes[i];
        i += 1;
    }
    out
}

/// Turns an LSM body's result into the hook's return value.
#[inline(always)]
pub const fn ret_lsm(ret: Result<(), Errno>) -> i64 {
    match ret {
        Ok(()) => 0,
        // Without black_box, LLVM turns `if flags & F != 0 { Err(EPERM) }
        // else { Ok(()) }` into 32-bit shifts and a sign extension
        // (`movsx`), after which the verifier no longer knows that R0 lies
        // in [-MAX_ERRNO, 0] and rejects the program. Hiding the error
        // number keeps a branch, on which the verifier knows the value. It
        // is hidden as 64 bits: the verifier does not follow a 32-bit
        // spill reloaded with sign extension.
        Err(e) => -core::hint::black_box(e.get() as i64),
    }
}

/// Reads context slot `index` and decodes it.
///
/// # Safety
///
/// `ctx` must be the program's context and slot `index` must hold a value
/// of type `T` as the kernel passed it.
#[inline(always)]
pub unsafe fn ctx_arg<T: crate::hooks::FromCtx>(ctx: *const u64, index: usize) -> T {
    unsafe { T::from_ctx(ctx.add(index).read()) }
}

/// Fails to compile unless a map value type is valid for every bit pattern
/// and not empty: the kernel refuses maps with values of size zero. Its
/// alignment must not exceed the 8 bytes the kernel aligns values to.
pub const fn assert_map_value<T: crate::maps::Pod>() {
    assert!(
        core::mem::size_of::<T>() != 0,
        "a map value type must not be empty"
    );
    assert!(
        core::mem::align_of::<T>() <= 8,
        "a map value type must not need more than 8-byte alignment"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_have_a_nul_after_each_part() {
        const PARTS: &[&str] = &["BPF_CORE_KFUNC_V1", "f", "i32", ""];
        let r: [u8; record_len(PARTS)] = record(PARTS);
        assert_eq!(&r, b"BPF_CORE_KFUNC_V1\0f\0i32\0\0");
    }

    #[test]
    fn kfunc_types_take_the_record_spelling() {
        assert_eq!(kfunc_type("i32"), "i32");
        assert_eq!(kfunc_type("()"), "()");
        assert_eq!(kfunc_type("Kptr < file >"), "Kptr < file >");
        assert_eq!(kfunc_type("* const u8"), "*const u8");
        assert_eq!(kfunc_type("*const  u8"), "*const u8");
    }

    #[test]
    fn kfunc_types_take_struct_pointers() {
        assert_eq!(kfunc_type("* const file"), "* const file");
        assert_eq!(kfunc_type("* mut bpf :: bpf_dynptr"), "* mut bpf :: bpf_dynptr");
    }

    #[test]
    #[should_panic]
    fn kfunc_types_refuse_others() {
        kfunc_type("*mut u8");
    }

    #[test]
    fn field_types() {
        assert!(is_field_type("u32"));
        assert!(is_field_type("i8"));
        assert!(is_field_type("ptr_inode"));
        assert!(is_field_type("embed_qstr"));
        assert!(is_field_type("addr"));
        assert!(!is_field_type("embed_"));
        assert!(!is_field_type("ptr_"));
        assert!(!is_field_type("usize"));
        assert!(!is_field_type("bool"));
    }
}

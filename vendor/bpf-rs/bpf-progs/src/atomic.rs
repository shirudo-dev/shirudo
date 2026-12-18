// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Atomic operations on map values.
//!
//! An [`Array`](crate::Array) value is shared by every CPU, so a counter
//! that several CPUs increment needs an atomic add, or increments get lost.
//! A map of `u64` declared with [`maps!`](crate::maps!) has `fetch_add`:
//!
//! ```ignore
//! bpf_progs::maps! {
//!     static CALLS: Array<u64, 1>;
//! }
//!
//! let before: Option<u64> = CALLS.fetch_add(0, 1);
//! ```
//!
//! `fetch_add(index, value)` adds `value` to the value at `index` in one
//! atomic instruction and returns the value before the addition, or `None`
//! when `index` is out of range. It compiles to the `BPF_ATOMIC` `BPF_ADD`
//! instruction with `BPF_FETCH`.
//!
//! Rust's `AtomicU64::fetch_add` is not available for the BPF targets,
//! whose `core` has atomic loads and stores only. Until it is, the add goes
//! through a C function that the build driver generates and links, which
//! compiles to the instruction; the driver says so with `--cfg bpf_c_shim`.
//! Calling `fetch_add` without it fails to compile.

mod sealed {
    pub trait Sealed {}
    impl Sealed for u64 {}
}

/// Request atomic operations on shared map memory from the build driver.
#[macro_export]
macro_rules! shared_atomic_support {
    () => {
        $crate::__c_shim_required!("shared atomics");
        $crate::__core_record!("BPF_CORE_SHARED_ATOMIC_V1");
    };
}

unsafe extern "C" {
    fn __bpf_shared_cmpxchg_u32(ptr: *mut u32, old: u32, new: u32) -> u32;
    fn __bpf_shared_load_acquire_u32(ptr: *const u32) -> u32;
}

/// Atomically compare and exchange, returning the old value.
///
/// # Safety
/// `ptr` must be aligned, live shared memory for a `u32`, and all
/// concurrent accesses to that integer must use compatible atomics.
#[inline(always)]
pub unsafe fn cmpxchg_u32(ptr: *mut u32, old: u32, new: u32) -> u32 {
    // SAFETY: the caller supplies the aligned shared memory.
    unsafe { __bpf_shared_cmpxchg_u32(ptr, old, new) }
}

/// Load a shared integer with acquire ordering.
///
/// # Safety
/// `ptr` must be aligned, live shared memory for a `u32`, and all
/// concurrent accesses to that integer must use compatible atomics.
#[inline(always)]
pub unsafe fn load_acquire_u32(ptr: *const u32) -> u32 {
    // SAFETY: the caller supplies the aligned shared memory.
    unsafe { __bpf_shared_load_acquire_u32(ptr) }
}

/// A value type with an atomic fetch-and-add on map values of type `T`.
/// Implemented for `u64` on `u64` values.
pub trait FetchAdd<T>: sealed::Sealed + Copy {
    /// Adds `value` to `*ptr` atomically and returns the old value.
    ///
    /// # Safety
    ///
    /// `ptr` must point to a map value of type `T`, and the calling
    /// function must record the use with the crate's private
    /// `__core_atomic_use!`.
    #[doc(hidden)]
    unsafe fn fetch_add(ptr: *mut T, value: Self) -> Self;
}

impl FetchAdd<u64> for u64 {
    #[inline(always)]
    unsafe fn fetch_add(ptr: *mut u64, value: u64) -> u64 {
        // SAFETY: the caller passes a pointer to a u64 map value.
        unsafe { crate::__private::atomic_fetch_add_u64(ptr, value) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};

    #[unsafe(no_mangle)]
    unsafe extern "C" fn __bpf_shared_cmpxchg_u32(ptr: *mut u32, old: u32, new: u32) -> u32 {
        // SAFETY: the test passes a pointer to an AtomicU32.
        unsafe { AtomicU32::from_ptr(ptr) }
            .compare_exchange(old, new, Ordering::SeqCst, Ordering::SeqCst)
            .unwrap_or_else(|value| value)
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn __bpf_shared_load_acquire_u32(ptr: *mut u32) -> u32 {
        // SAFETY: the test passes a pointer to an AtomicU32.
        unsafe { AtomicU32::from_ptr(ptr) }.load(Ordering::Acquire)
    }

    #[test]
    fn shared_cmpxchg_returns_the_old_value() {
        let value = AtomicU32::new(1);
        let ptr = value.as_ptr();
        // SAFETY: ptr points to the live atomic value for this test.
        unsafe {
            assert_eq!(cmpxchg_u32(ptr, 1, 2), 1);
            assert_eq!(cmpxchg_u32(ptr, 1, 3), 2);
            assert_eq!(load_acquire_u32(ptr), 2);
        }
    }
}

/// Adds to a `u64` in map memory and returns the previous value.
///
/// The pointer must be aligned, non-null, and point to a writable `u64`
/// in map memory for the duration of this call. The caller must enforce
/// those requirements in an `unsafe` block.
#[macro_export]
macro_rules! atomic_fetch_add {
    ($ptr:expr, $value:expr) => {{
        $crate::__core_atomic_use!(u64, "atomic_fetch_add");
        $crate::__private::atomic_fetch_add_u64($ptr, $value)
    }};
}

#[cfg(all(test, bpf_c_shim))]
mod fetch_add_tests {
    use core::sync::atomic::{AtomicU64, Ordering};

    #[unsafe(no_mangle)]
    unsafe extern "C" fn __bpf_atomic_fetch_add_u64(ptr: *mut u64, value: u64) -> u64 {
        // SAFETY: the test passes a properly aligned AtomicU64.
        unsafe { (&*ptr.cast::<AtomicU64>()).fetch_add(value, Ordering::SeqCst) }
    }

    #[test]
    fn add_returns_previous_value() {
        let count = AtomicU64::new(4);
        // SAFETY: the pointer is aligned and lives for the call.
        let old = unsafe { crate::atomic_fetch_add!(count.as_ptr(), 3) };
        assert_eq!(old, 4);
        assert_eq!(count.load(Ordering::SeqCst), 7);
    }
}

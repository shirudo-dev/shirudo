// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Kernel task and task VMA iterators.
//!
//! Iterator state must stay at the same stack address from `start` through
//! destruction. Pin each iterator before starting it. Its destructor calls
//! the matching kernel destroy kfunc even when `start` returns an error.
//! The verifier checks the permitted program types and RCU context.

use core::ffi::c_void;
use core::marker::PhantomPinned;
use core::mem::MaybeUninit;
use core::pin::Pin;

/// Request the iterator and RCU kfuncs from the build driver.
#[macro_export]
macro_rules! task_iterator_support {
    () => {
        $crate::__c_shim_required!("task iterators");
        $crate::__core_record!("BPF_CORE_TASK_ITER_V1");
    };
}

unsafe extern "C" {
    fn __bpf_iter_task_new(iter: *mut c_void, task: *const c_void, flags: u32) -> i32;
    fn __bpf_iter_task_next(iter: *mut c_void) -> *mut c_void;
    fn __bpf_iter_task_destroy(iter: *mut c_void);
    fn __bpf_iter_vma_new(iter: *mut c_void, task: *const c_void, address: u64) -> i32;
    fn __bpf_iter_vma_next(iter: *mut c_void) -> *mut c_void;
    fn __bpf_iter_vma_destroy(iter: *mut c_void);
    fn __bpf_rcu_lock();
    fn __bpf_rcu_unlock();
}

/// Walk all processes with `TaskIter::start`.
pub const ALL_PROCESSES: u32 = 0;

/// RCU read-side critical section, released when the guard is dropped.
pub struct RcuGuard {
    _private: (),
}

impl RcuGuard {
    /// Enter an RCU read-side critical section.
    #[inline(always)]
    pub fn lock() -> Self {
        // SAFETY: the verifier checks that the program can call the kfunc.
        unsafe { __bpf_rcu_lock() };
        Self { _private: () }
    }
}

impl Drop for RcuGuard {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: lock created this guard and each guard unlocks once.
        unsafe { __bpf_rcu_unlock() };
    }
}

macro_rules! iterator {
    ($name:ident, $words:expr, $new:ident, $next:ident, $destroy:ident,
     $arg:ident: $argtype:ty) => {
        /// A pinned kernel iterator, destroyed on drop after it is started.
        pub struct $name {
            state: MaybeUninit<[u64; $words]>,
            started: bool,
            _pin: PhantomPinned,
        }

        impl $name {
            /// An unstarted iterator. Pin it before calling `start`.
            pub const fn new() -> Self {
                Self {
                    state: MaybeUninit::uninit(),
                    started: false,
                    _pin: PhantomPinned,
                }
            }

            /// Initialize the iterator and return the kfunc's status.
            ///
            /// # Safety
            /// `task` must be a valid kernel task pointer, or null when the
            /// selected task iterator flags permit null. The program must
            /// hold any RCU protection the kernel requires.
            #[inline(always)]
            pub unsafe fn start(self: Pin<&mut Self>, task: *const c_void, $arg: $argtype) -> i32 {
                // SAFETY: accessing fields does not move the pinned state.
                let this = unsafe { self.get_unchecked_mut() };
                if this.started {
                    return -22;
                }
                this.started = true;
                // SAFETY: the caller supplies the task and kernel context.
                unsafe { $new(this.state.as_mut_ptr().cast(), task, $arg) }
            }

            /// Advance and return the kernel pointer, or null at the end.
            ///
            /// The pointer remains valid only as long as the kernel permits;
            /// callers must not use it after advancing or destroying the iterator.
            #[inline(always)]
            pub fn next(self: Pin<&mut Self>) -> *mut c_void {
                // SAFETY: accessing fields does not move the pinned state.
                let this = unsafe { self.get_unchecked_mut() };
                if !this.started {
                    return core::ptr::null_mut();
                }
                // SAFETY: start initialized this state at its pinned address.
                unsafe { $next(this.state.as_mut_ptr().cast()) }
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl Drop for $name {
            #[inline(always)]
            fn drop(&mut self) {
                if self.started {
                    // SAFETY: start initialized the state at its pinned address.
                    unsafe { $destroy(self.state.as_mut_ptr().cast()) };
                }
            }
        }
    };
}

iterator!(TaskIter, 3, __bpf_iter_task_new, __bpf_iter_task_next,
          __bpf_iter_task_destroy, flags: u32);
iterator!(VmaIter, 1, __bpf_iter_vma_new, __bpf_iter_vma_next,
          __bpf_iter_vma_destroy, address: u64);

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static DESTROYS: AtomicUsize = AtomicUsize::new(0);

    #[unsafe(no_mangle)]
    extern "C" fn __bpf_iter_task_new(_: *mut c_void, _: *const c_void, _: u32) -> i32 {
        -16
    }
    #[unsafe(no_mangle)]
    extern "C" fn __bpf_iter_task_next(_: *mut c_void) -> *mut c_void {
        core::ptr::null_mut()
    }
    #[unsafe(no_mangle)]
    extern "C" fn __bpf_iter_task_destroy(_: *mut c_void) {
        DESTROYS.fetch_add(1, Ordering::Relaxed);
    }

    #[test]
    fn destroys_after_failed_start_and_rejects_reinitialization() {
        DESTROYS.store(0, Ordering::Relaxed);
        {
            let mut iter = core::pin::pin!(TaskIter::new());
            // SAFETY: the stub does not dereference the task pointer.
            assert_eq!(
                unsafe { iter.as_mut().start(core::ptr::null(), ALL_PROCESSES) },
                -16
            );
            // SAFETY: the stub does not dereference the task pointer.
            assert_eq!(
                unsafe { iter.as_mut().start(core::ptr::null(), ALL_PROCESSES) },
                -22
            );
            assert!(iter.as_mut().next().is_null());
        }
        assert_eq!(DESTROYS.load(Ordering::Relaxed), 1);
    }
}

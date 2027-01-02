// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Map definitions.
//!
//! [`maps!`](crate::maps!) declares maps in the `.maps` section with the BTF
//! layout libbpf reads, the same as libbpf's `__uint` and `__type` macros
//! in C:
//!
//! ```c
//! struct {
//!     __uint(type, BPF_MAP_TYPE_ARRAY);   // int (*type)[2];
//!     __uint(max_entries, 2);             // int (*max_entries)[2];
//!     __type(key, __u32);                 // __u32 *key;
//!     __type(value, __u64);               // __u64 *value;
//! } SEEN SEC(".maps");
//! ```
//!
//! Each map gets its own non-generic struct, named like the map. The kernel
//! rejects a generic Rust type name such as `Map<u64, 2>` in map BTF.
//!
//! A map value type implements [`Pod`]. The map's memory starts zeroed,
//! and user space and other programs may write any bytes into it, so a
//! type whose values are not valid for every bit pattern (`bool`,
//! `NonZeroU32`, references, [`Kptr`](crate::Kptr)) cannot be a map value.
//! The integer types and arrays of `Pod` implement it; a `#[repr(C)]`
//! struct of `Pod` fields without padding can implement it too:
//!
//! ```ignore
//! #[derive(Clone, Copy)]
//! #[repr(C)]
//! struct Stats {
//!     calls: u64,
//!     cpu: u32,
//!     _pad: u32,
//! }
//!
//! // SAFETY: repr(C), only integer fields, no padding.
//! unsafe impl bpf_progs::Pod for Stats {}
//! ```
//!
//! The value type's name goes into the map's BTF, and the kernel accepts
//! only C identifiers there. A value type with a generic name
//! (`Wrapper<u64>`) or a tuple compiles but fails to load. `Pod` is not
//! implemented for tuples or generic wrappers for that reason; do not
//! implement it for a generic type of your own either.
//!
//! A map value can change at any time: other CPUs, other programs and user
//! space write it, and so do `set` and `fetch_add`. A reference into the
//! map would promise a value that does not change while the reference
//! lives, which nothing guarantees, so the maps hand out no references.
//! `get` returns a copy, made with a volatile read, and `set` writes a whole
//! value through `bpf_map_update_elem`.
//!
//! - A copy of a value that someone writes at the same time can mix old and
//!   new bytes. It is still a valid value, because the type is [`Pod`].
//! - A `get` followed by a `set` is not atomic: a write in between is lost.
//!   For a counter in an [`Array`], which every CPU shares, use
//!   `fetch_add` (see [`atomic`](crate::atomic)).
//! - A [`PerCpuArray`] has one copy of each value per CPU, so programs on
//!   other CPUs do not write the current CPU's copy. Two runs on one CPU
//!   can still interleave on a preemptible kernel, where a task running a
//!   program can be preempted by another that runs a program on the same
//!   map, and user space can write every CPU's copy at any time.

use core::ffi::c_void;
use core::marker::PhantomData;

use crate::errno::{Errno, Result};
use crate::helpers::raw;

/// Map type numbers, as `enum bpf_map_type` in the kernel UAPI.
pub mod kind {
    /// `BPF_MAP_TYPE_PERCPU_HASH`
    pub const PERCPU_HASH: usize = 5;
    /// `BPF_MAP_TYPE_ARRAY`
    pub const ARRAY: usize = 2;
    /// `BPF_MAP_TYPE_PERCPU_ARRAY`
    pub const PERCPU_ARRAY: usize = 6;
    /// `BPF_MAP_TYPE_SK_STORAGE`
    pub const SK_STORAGE: usize = 24;
    /// `BPF_MAP_TYPE_TASK_STORAGE`
    pub const TASK_STORAGE: usize = 29;
}

/// Map creation flags, as `map_flags` in the kernel UAPI.
pub mod map_flags {
    /// `BPF_F_NO_PREALLOC`, which local storage maps require.
    pub const NO_PREALLOC: usize = 1;
    /// `BPF_F_CLONE`: a socket's storage is copied to the sockets cloned
    /// from it.
    pub const CLONE: usize = 1 << 9;
}

/// Flags for a local storage lookup, as in the kernel UAPI.
pub mod storage {
    /// `BPF_LOCAL_STORAGE_GET_F_CREATE`: create a zeroed value when the
    /// object has none.
    pub const GET_F_CREATE: u64 = 1;
}

/// Update flags for `bpf_map_update_elem`, as in the kernel UAPI.
pub mod flags {
    /// `BPF_ANY`: create or update.
    pub const ANY: u64 = 0;
    /// `BPF_NOEXIST`: create only.
    pub const NOEXIST: u64 = 1;
    /// `BPF_EXIST`: update only.
    pub const EXIST: u64 = 2;
}

/// A type that can be a map value: every bit pattern of its size is a
/// valid value.
///
/// # Safety
///
/// Implementing `Pod` promises that the type:
///
/// - is valid for every bit pattern, including all zeroes: no `bool`,
///   `char`, enum, `NonZero*` or other type with invalid values, at any
///   depth;
/// - holds no pointers or references, which a write from user space
///   could point anywhere;
/// - has no padding bytes, because a value is copied into the map byte for
///   byte: add explicit fields for the space instead;
/// - has no invariants between its fields that other writers could break;
/// - is `#[repr(C)]` (or `#[repr(transparent)]`) when it is a struct, so
///   that user space sees the layout the program does.
///
/// `#[derive(bpf_progs::Pod)]` checks field types and rejects padding on a
/// non-generic `#[repr(C)]` struct with named fields. The struct must also
/// implement `Copy`.
///
/// ```
/// #[repr(C)]
/// #[derive(Clone, Copy, bpf_progs::Pod)]
/// struct Value { count: u64, cpu: u32, pad: u32 }
/// ```
///
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Clone, Copy, bpf_progs::Pod)]
/// struct Padded { byte: u8, count: u64 }
/// ```
///
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Clone, Copy, bpf_progs::Pod)]
/// struct Invalid { flag: bool }
/// ```
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be a map value: it does not implement `bpf_progs::Pod`",
    note = "a map value must be valid for every bit pattern and hold no pointers or references; \
            see the documentation of `bpf_progs::Pod`"
)]
pub unsafe trait Pod: Copy + 'static {}

macro_rules! pod {
    ($($t:ty),*) => {$(
        // SAFETY: integers are valid for every bit pattern.
        unsafe impl Pod for $t {}
    )*};
}

pod!(u8, u16, u32, u64, i8, i16, i32, i64);

// SAFETY: an array of `Pod` has no padding between its elements and is
// valid for every bit pattern when its elements are.
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}

/// An array map of `N` values of type `T`, shared by all CPUs. Use it in
/// [`maps!`](crate::maps!).
pub struct Array<T, const N: usize>(PhantomData<T>);

/// An array map of `N` values of type `T`, with one copy per CPU. Use it in
/// [`maps!`](crate::maps!).
pub struct PerCpuArray<T, const N: usize>(PhantomData<T>);

/// A hash map with one value per CPU for each key.
pub struct PerCpuHash<K, V, const N: usize>(PhantomData<(K, V)>);

/// A task local storage map: one value of type `T` per task, created
/// with `BPF_F_NO_PREALLOC` and the extra flags `F`. Use it in
/// [`maps!`](crate::maps!).
pub struct TaskStorage<T, const F: usize = 0>(PhantomData<T>);

/// A task storage map accessed only through atomic fields.
pub struct AtomicTaskStorage<T, const F: usize = 0>(PhantomData<T>);

/// A socket local storage map: one value of type `T` per socket, created
/// with `BPF_F_NO_PREALLOC` and the extra flags `F`. Use it in
/// [`maps!`](crate::maps!).
pub struct SkStorage<T, const F: usize = 0>(PhantomData<T>);

/// Looks up `index` in an array map.
///
/// # Safety
///
/// `map` must be a map definition in `.maps` whose value type is `T`.
#[doc(hidden)]
#[inline(always)]
pub unsafe fn array_lookup<T>(map: *const c_void, index: u32) -> *mut T {
    let key = index;
    unsafe { raw::bpf_map_lookup_elem(map.cast_mut(), (&raw const key).cast()) }.cast()
}

/// Writes `value` at `index` in an array map.
///
/// # Safety
///
/// As [`array_lookup`].
#[doc(hidden)]
#[inline(always)]
pub unsafe fn array_update<T>(map: *const c_void, index: u32, value: &T) -> Result {
    let key = index;
    let ret = unsafe {
        raw::bpf_map_update_elem(
            map.cast_mut(),
            (&raw const key).cast(),
            (value as *const T).cast(),
            flags::ANY,
        )
    };
    Errno::check(ret).map(|_| ())
}

#[doc(hidden)]
#[macro_export]
macro_rules! __map_def {
    ($(#[$meta:meta])* $vis:vis $name:ident, $kind:expr, $value:ty, $entries:tt) => {
        // BTF for libbpf: each member is a pointer whose target encodes the
        // setting, so its value is never read.
        #[allow(non_camel_case_types, dead_code)]
        #[repr(C)]
        $vis struct $name {
            r#type: *const [i32; $kind],
            max_entries: *const [i32; $entries],
            key: *const u32,
            value: *const $value,
        }

        // SAFETY: the struct holds only null pointers that describe the map;
        // the map's contents are reached through helpers.
        unsafe impl ::core::marker::Sync for $name {}

        const _: () = $crate::__private::assert_map_value::<$value>();

        $(#[$meta])*
        #[unsafe(no_mangle)]
        #[unsafe(link_section = ".maps")]
        $vis static $name: $name = $name {
            r#type: ::core::ptr::null(),
            max_entries: ::core::ptr::null(),
            key: ::core::ptr::null(),
            value: ::core::ptr::null(),
        };

        #[allow(dead_code)]
        impl $name {
            /// The number of entries.
            pub const MAX_ENTRIES: u32 = $entries as u32;

            #[inline(always)]
            fn as_map(&self) -> *const ::core::ffi::c_void {
                (self as *const Self).cast()
            }

            /// A raw pointer to the map value, or null when `index` is out
            /// of range. Other program runs or user space can change the
            /// value at any time. The pointer is valid only for this run.
            /// Do not turn it into a Rust reference to shared map memory.
            #[inline(always)]
            pub fn get_ptr(&self, index: u32) -> *mut $value {
                // SAFETY: the map's value type is `$value`.
                unsafe { $crate::maps::array_lookup::<$value>(self.as_map(), index) }
            }

            /// A copy of the value at `index`, or `None` when `index` is out
            /// of range. In a per-CPU map this reads the current CPU's copy.
            /// Others may change the value right after the read.
            #[inline(always)]
            pub fn get(&self, index: u32) -> ::core::option::Option<$value> {
                // SAFETY: the map's value type is `$value`.
                let ptr = unsafe { $crate::maps::array_lookup::<$value>(self.as_map(), index) };
                if ptr.is_null() {
                    ::core::option::Option::None
                } else {
                    // SAFETY: a lookup that succeeds returns a pointer to a
                    // value of the map, which lives as long as the map and
                    // is 8-byte aligned, enough for any map value type.
                    // The type is `Pod`, so any bytes are a valid value.
                    ::core::option::Option::Some(unsafe { ::core::ptr::read_volatile(ptr) })
                }
            }

            /// Writes `value` at `index` with `bpf_map_update_elem`, which
            /// copies it into the map. In a per-CPU map this writes the
            /// current CPU's copy.
            #[inline(always)]
            pub fn set(&self, index: u32, value: &$value) -> $crate::Result {
                // SAFETY: the map's value type is `$value`.
                unsafe { $crate::maps::array_update::<$value>(self.as_map(), index, value) }
            }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __map_array {
    ($name:ident, $value:ty) => {
        #[allow(dead_code)]
        impl $name {
            /// Adds `value` to the value at `index` in one atomic
            /// instruction and returns the value before the addition, or
            /// `None` when `index` is out of range. Other CPUs adding to
            /// the same value lose no increments. Available for `u64`
            /// values; see the `bpf_progs::atomic` module.
            #[inline(always)]
            pub fn fetch_add<V: $crate::atomic::FetchAdd<$value>>(
                &self,
                index: u32,
                value: V,
            ) -> ::core::option::Option<V> {
                $crate::__core_atomic_use!(V, "fetch_add");
                // SAFETY: the map's value type is `$value`.
                let ptr = unsafe { $crate::maps::array_lookup::<$value>(self.as_map(), index) };
                if ptr.is_null() {
                    ::core::option::Option::None
                } else {
                    // SAFETY: a lookup that succeeds returns a pointer to a
                    // value of the map, which lives as long as the map; the
                    // use is recorded above.
                    ::core::option::Option::Some(unsafe { V::fetch_add(ptr, value) })
                }
            }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __map_storage {
    ($(#[$meta:meta])* $vis:vis $name:ident, $kind:expr, $value:ty, $flags:expr,
     $get:path) => {
        // BTF for libbpf, as in `__map_def!`; local storage has no
        // max_entries and an `int` key.
        #[allow(non_camel_case_types, dead_code)]
        #[repr(C)]
        $vis struct $name {
            r#type: *const [i32; $kind],
            map_flags: *const [i32; $crate::maps::map_flags::NO_PREALLOC | ($flags)],
            key: *const i32,
            value: *const $value,
        }

        // SAFETY: as in `__map_def!`.
        unsafe impl ::core::marker::Sync for $name {}

        const _: () = $crate::__private::assert_map_value::<$value>();

        $(#[$meta])*
        #[unsafe(no_mangle)]
        #[unsafe(link_section = ".maps")]
        $vis static $name: $name = $name {
            r#type: ::core::ptr::null(),
            map_flags: ::core::ptr::null(),
            key: ::core::ptr::null(),
            value: ::core::ptr::null(),
        };

        #[allow(dead_code)]
        impl $name {
            /// A pointer to the value of `owner`, creating a zeroed one
            /// first with [`storage::GET_F_CREATE`]($crate::maps::storage),
            /// or null.
            ///
            /// The pointer is to map memory that other programs and user
            /// space write at any time; it is meant for helpers and kfuncs
            /// that take map memory (`bpf_dynptr_from_mem`).
            ///
            /// # Safety
            ///
            /// `owner` must be a BTF pointer to the object type of the map
            /// (`struct task_struct`, `struct sock`), as the helper takes.
            #[inline(always)]
            pub unsafe fn get_ptr(&self, owner: *const ::core::ffi::c_void, flags: u64)
                -> *mut $value
            {
                // SAFETY: the map's value type is `$value`; the caller
                // passes the owner the helper expects.
                unsafe {
                    $get(
                        (self as *const Self).cast_mut().cast(),
                        owner.cast_mut(),
                        ::core::ptr::null_mut(),
                        flags,
                    )
                }
                .cast()
            }

            /// A copy of the value of `owner`, or `None` when it has none.
            ///
            /// # Safety
            ///
            /// As [`get_ptr`](Self::get_ptr).
            #[inline(always)]
            pub unsafe fn get(&self, owner: *const ::core::ffi::c_void)
                -> ::core::option::Option<$value>
            {
                // SAFETY: as get_ptr.
                let ptr = unsafe { self.get_ptr(owner, 0) };
                if ptr.is_null() {
                    ::core::option::Option::None
                } else {
                    // SAFETY: a lookup that succeeds returns a pointer to a
                    // value of the map; the type is `Pod`.
                    ::core::option::Option::Some(unsafe { ::core::ptr::read_volatile(ptr) })
                }
            }
        }
    };
}

/// Looks up the current task's storage as a raw map-value pointer.
///
/// # Safety
/// `map` must be a task storage map whose value type is `T`.
#[doc(hidden)]
#[inline(always)]
pub unsafe fn current_task_storage_ptr<T>(
    map: *const c_void,
    _task: crate::helpers::CurrentTask,
    flags: u64,
) -> *mut T {
    // SAFETY: the caller supplies the task storage map and value type;
    // the kernel helper returns the current task's BTF pointer.
    unsafe {
        raw::bpf_task_storage_get(
            map.cast_mut(), raw::bpf_get_current_task_btf(),
            core::ptr::null_mut(), flags,
        )
    }.cast()
}

/// Looks up storage belonging to the current task.
///
/// # Safety
/// `map` must be a task storage map whose value type is `T`.
#[doc(hidden)]
#[inline(always)]
pub unsafe fn current_task_storage_get<T: Pod>(
    map: *const c_void,
    _task: crate::helpers::CurrentTask,
    flags: u64,
) -> Option<T> {
    // SAFETY: the kernel returns the current task as a BTF task pointer;
    // the caller supplies the task storage map and its value type.
    let ptr = unsafe {
        raw::bpf_task_storage_get(
            map.cast_mut(), raw::bpf_get_current_task_btf(),
            core::ptr::null_mut(), flags,
        )
    }.cast::<T>();
    if ptr.is_null() {
        None
    } else {
        // SAFETY: successful lookup returns a value of the map's type.
        Some(unsafe { core::ptr::read_volatile(ptr) })
    }
}

/// Deletes storage belonging to the current task.
///
/// # Safety
/// `map` must be a task storage map.
#[doc(hidden)]
#[inline(always)]
pub unsafe fn current_task_storage_delete(
    map: *const c_void,
    _task: crate::helpers::CurrentTask,
) -> Result {
    // SAFETY: the caller supplies a task storage map and the helper returns
    // the current task as a BTF task pointer.
    let ret = unsafe {
        raw::bpf_task_storage_delete(map.cast_mut(), raw::bpf_get_current_task_btf())
    };
    Errno::check(ret).map(|_| ())
}

#[doc(hidden)]
#[macro_export]
macro_rules! __task_storage_current {
    ($name:ident, $value:ty) => {
        #[allow(dead_code)]
        impl $name {
            /// Copies the current task's value, creating it when requested.
            #[inline(always)]
            pub fn get_current(&self, task: $crate::helpers::CurrentTask, flags: u64)
                -> ::core::option::Option<$value>
            {
                // SAFETY: this definition is a task storage map of `$value`.
                unsafe { $crate::maps::current_task_storage_get(
                    (self as *const Self).cast(), task, flags) }
            }

            /// A raw pointer to current-task map memory, or null. The caller
            /// must establish the pointer's lifetime and access rules before
            /// dereferencing it or passing it to a helper.
            #[inline(always)]
            pub fn get_current_ptr(&self, task: $crate::helpers::CurrentTask, flags: u64)
                -> *mut $value
            {
                // SAFETY: this definition is a task storage map of `$value`.
                unsafe { $crate::maps::current_task_storage_ptr(
                    (self as *const Self).cast(), task, flags) }
            }

            /// Deletes the current task's value.
            #[inline(always)]
            pub fn delete_current(&self, task: $crate::helpers::CurrentTask) -> $crate::Result {
                // SAFETY: this definition is a task storage map.
                unsafe { $crate::maps::current_task_storage_delete(
                    (self as *const Self).cast(), task) }
            }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __map_atomic_task_storage {
    ($(#[$meta:meta])* $vis:vis $name:ident, $value:ty, $flags:expr) => {
        #[allow(non_camel_case_types, dead_code)]
        #[repr(C)]
        $vis struct $name {
            r#type: *const [i32; $crate::maps::kind::TASK_STORAGE],
            map_flags: *const [i32; $crate::maps::map_flags::NO_PREALLOC | ($flags)],
            key: *const i32,
            value: *const $value,
        }
        // SAFETY: the definition contains only null map description pointers.
        unsafe impl ::core::marker::Sync for $name {}
        const _: () = $crate::__private::assert_map_value::<$value>();
        const _: () = assert!(::core::mem::align_of::<$value>() <= 8);
        $crate::shared_atomic_support!();
        $(#[$meta])*
        #[unsafe(no_mangle)]
        #[unsafe(link_section = ".maps")]
        $vis static $name: $name = $name {
            r#type: ::core::ptr::null(), map_flags: ::core::ptr::null(),
            key: ::core::ptr::null(), value: ::core::ptr::null(),
        };
        #[allow(dead_code)]
        impl $name {
            /// Looks up a task's storage, retaining the RCU guard's lifetime.
            #[inline(always)]
            pub fn get<'a, T: $crate::kernel::TaskType>(
                &self, guard: &'a $crate::iter::RcuGuard,
                task: $crate::Kptr<'_, T>, flags: u64,
            ) -> ::core::option::Option<$crate::atomic::AtomicTaskValue<'a, $value>> {
                // SAFETY: the map value is `$value`, task is struct
                // task_struct and the guard protects the lookup.
                let ptr = unsafe {
                    $crate::helpers::raw::bpf_task_storage_get(
                        (self as *const Self).cast_mut().cast(),
                        task.as_ptr().cast_mut().cast(), ::core::ptr::null_mut(), flags,
                    )
                }.cast::<$value>();
                if ptr.is_null() { ::core::option::Option::None } else {
                    // SAFETY: the value stays live under the RCU guard.
                    ::core::option::Option::Some(unsafe {
                        $crate::atomic::AtomicTaskValue::from_raw(ptr, guard)
                    })
                }
            }
            /// Deletes a task's storage.
            #[inline(always)]
            pub fn delete<T: $crate::kernel::TaskType>(
                &self, _guard: &$crate::iter::RcuGuard, task: $crate::Kptr<'_, T>,
            ) -> $crate::Result {
                // SAFETY: this is task storage and T is struct task_struct.
                let ret = unsafe { $crate::helpers::raw::bpf_task_storage_delete(
                    (self as *const Self).cast_mut().cast(), task.as_ptr().cast_mut().cast()) };
                $crate::Errno::check(ret).map(|_| ())
            }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __map_percpu_hash {
    ($(#[$meta:meta])* $vis:vis $name:ident, $key:ty, $value:ty, $entries:tt) => {
        #[allow(non_camel_case_types, dead_code)]
        #[repr(C)]
        $vis struct $name {
            r#type: *const [i32; $crate::maps::kind::PERCPU_HASH],
            max_entries: *const [i32; $entries],
            key: *const $key,
            value: *const $value,
        }
        unsafe impl ::core::marker::Sync for $name {}
        const _: () = $crate::__private::assert_map_value::<$key>();
        const _: () = $crate::__private::assert_map_value::<$value>();
        $(#[$meta])*
        #[unsafe(no_mangle)]
        #[unsafe(link_section = ".maps")]
        $vis static $name: $name = $name {
            r#type: ::core::ptr::null(), max_entries: ::core::ptr::null(),
            key: ::core::ptr::null(), value: ::core::ptr::null(),
        };
        #[allow(dead_code)]
        impl $name {
            /// Returns map memory for the current CPU, or null. Concurrent
            /// programs and userspace may change it.
            #[inline(always)]
            pub fn get_ptr(&self, key: &$key) -> *mut $value {
                unsafe { $crate::helpers::raw::bpf_map_lookup_elem(
                    (self as *const Self).cast_mut().cast(),
                    (key as *const $key).cast()) }.cast()
            }
            /// Inserts or updates the current CPU's value.
            #[inline(always)]
            pub fn set(&self, key: &$key, value: &$value, flags: u64) -> $crate::Result {
                let ret = unsafe { $crate::helpers::raw::bpf_map_update_elem(
                    (self as *const Self).cast_mut().cast(),
                    (key as *const $key).cast(), (value as *const $value).cast(), flags) };
                $crate::Errno::check(ret).map(|_| ())
            }
        }
    };
}

/// Declares maps.
///
/// ```ignore
/// bpf_progs::maps! {
///     static SEEN: Array<u64, 2>;
///     /// Per-CPU counters.
///     pub static PER_CPU: PerCpuArray<u64, 1>;
/// }
/// ```
///
/// `Array`, `PerCpuArray`, `TaskStorage` and `SkStorage` are written as
/// is, without a path: the macro matches them by name. A local storage map
/// takes extra creation flags as an optional second argument:
/// `SkStorage<u64, { bpf_progs::maps::map_flags::CLONE }>`. The entry count is a literal, a constant, or a
/// braced expression (`{ 2 * N }`). The value type implements [`Pod`]. Each
/// map becomes a static of a struct
/// with the same name, with `get` and `set` methods (and `fetch_add` for an
/// `Array`). The key is always `u32`.
#[macro_export]
macro_rules! maps {
    () => {};
    ($(#[$meta:meta])* $vis:vis static $name:ident : PerCpuHash<$key:ty, $value:ty, $entries:tt>; $($rest:tt)*) => {
        $crate::__map_percpu_hash!($(#[$meta])* $vis $name, $key, $value, $entries);
        $crate::maps!($($rest)*);
    };
    ($(#[$meta:meta])* $vis:vis static $name:ident : Array<$value:ty, $entries:tt>; $($rest:tt)*) => {
        $crate::__map_def!($(#[$meta])* $vis $name, $crate::maps::kind::ARRAY, $value, $entries);
        $crate::__map_array!($name, $value);
        $crate::maps!($($rest)*);
    };
    ($(#[$meta:meta])* $vis:vis static $name:ident : AtomicTaskStorage<$value:ty $(, $flags:tt)?>; $($rest:tt)*) => {
        $crate::__map_atomic_task_storage!($(#[$meta])* $vis $name, $value, 0 $(| $flags)?);
        $crate::maps!($($rest)*);
    };
    ($(#[$meta:meta])* $vis:vis static $name:ident : TaskStorage<$value:ty $(, $flags:tt)?>; $($rest:tt)*) => {
        $crate::__map_storage!($(#[$meta])* $vis $name, $crate::maps::kind::TASK_STORAGE, $value,
                               0 $(| $flags)?, $crate::helpers::raw::bpf_task_storage_get);
        $crate::__task_storage_current!($name, $value);
        $crate::maps!($($rest)*);
    };
    ($(#[$meta:meta])* $vis:vis static $name:ident : SkStorage<$value:ty $(, $flags:tt)?>; $($rest:tt)*) => {
        $crate::__map_storage!($(#[$meta])* $vis $name, $crate::maps::kind::SK_STORAGE, $value,
                               0 $(| $flags)?, $crate::helpers::raw::bpf_sk_storage_get);
        $crate::maps!($($rest)*);
    };
    ($(#[$meta:meta])* $vis:vis static $name:ident : PerCpuArray<$value:ty, $entries:tt>; $($rest:tt)*) => {
        $crate::__map_def!($(#[$meta])* $vis $name, $crate::maps::kind::PERCPU_ARRAY, $value, $entries);
        $crate::maps!($($rest)*);
    };
}

#[cfg(test)]
mod tests {
    use core::mem::size_of;

    use crate::maps::map_flags;

    crate::maps! {
        static TEST_ARRAY: Array<u64, 1>;
        static TEST_HASH: PerCpuHash<u32, u64, 128>;
        static TEST_TASK: TaskStorage<u64>;
        static TEST_SOCK: SkStorage<u64, { map_flags::CLONE }>;
    }

    #[test]
    fn local_storage_maps_have_the_libbpf_layout() {
        // type, map_flags, key and value: four pointers, no max_entries.
        assert_eq!(size_of::<TEST_HASH>(), 4 * size_of::<usize>());
        assert_eq!(size_of::<TEST_TASK>(), 4 * size_of::<usize>());
        assert_eq!(size_of::<TEST_SOCK>(), 4 * size_of::<usize>());
        assert_eq!(map_flags::NO_PREALLOC | map_flags::CLONE, 0x201);
        let _ = (&TEST_TASK, &TEST_SOCK);
        let _: fn(&TEST_TASK, crate::helpers::CurrentTask, u64) -> Option<u64> = TEST_TASK::get_current;
        let _: fn(&TEST_TASK, crate::helpers::CurrentTask) -> crate::Result = TEST_TASK::delete_current;
        let _: fn(&TEST_ARRAY, u32) -> *mut u64 = TEST_ARRAY::get_ptr;
    }
}

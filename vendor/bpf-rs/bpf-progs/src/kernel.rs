// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Handles to kernel objects and typed reads of their fields.
//!
//! A hook receives kernel objects as [`Kptr`]: an opaque handle that is
//! valid for one invocation of the hook. [`kernel_types!`](crate::kernel_types)
//! declares the kernel types a program reads and the fields it needs, by
//! name and type only:
//!
//! ```ignore
//! bpf_progs::kernel_types! {
//!     struct file {
//!         f_flags: u32,
//!         f_inode: Kptr<inode>,
//!     }
//!     struct inode {
//!         i_ino: u64,
//!     }
//! }
//!
//! bpf_progs::fentry!(vfs_fsync_range, fn on_fsync(file: Option<Kptr<file>>, _start: i64,
//!                                           _end: i64, _datasync: i32) {
//!     let Some(file) = file else { return };
//!     let flags: u32 = file.f_flags();
//!     if let Some(inode) = file.f_inode() {
//!         let ino: u64 = inode.i_ino();
//!     }
//!     let maybe: Option<u32> = file.try_get(file::f_flags);
//! });
//! ```
//!
//! Every read is a CO-RE read: the field's offset is not in the program but
//! relocated by the loader against the running kernel's BTF, so one object
//! works across kernels with different layouts.
//!
//! - `file.f_flags()` is a required read. When the running kernel's
//!   `struct file` has no `f_flags`, the loader fails the load if the read
//!   is reachable.
//! - `file.try_get(file::f_flags)` checks first whether the field exists
//!   and returns `None` when it does not.
//! - A field declared `Kptr<T>` returns `Option<Kptr<T>>`, `None` for a null
//!   pointer. With `try_get`, `None` means missing or null.
//!
//! Field types are `u8`, `u16`, `u32`, `u64`, `i8`, `i16`, `i32`, `i64`,
//! `Kptr<T>` for a pointer to another declared type, `Embed<T>` for a
//! struct member of declared type `T` held inside the object, which reads
//! as a `Kptr<T>` to the member, and `Addr` for a kernel address of another type
//! (`void *`, `const unsigned char *`), which reads as a `KernelAddr`.
//! `UserAddr` names an address in the current task. Type and field names are
//! the kernel's, as BTF has them. A field that has the same name as a method
//! of `Kptr` (`as_ptr`, `try_get`) can only be read with
//! `try_get`.
//!
//! The reads need a CO-RE backend, chosen by the build driver with a
//! `--cfg` flag, never by the program: `bpf_core_shim`, the interim one,
//! where a C file the driver generates and compiles with Clang does each
//! read, or `bpf_core_native`, reserved for rustc's own CO-RE support. A
//! program that uses `kernel_types!` without either fails to compile.
//!
//! With `bpf_core_shim`, a member of an anonymous struct or union inside a
//! kernel type reads as a field of the type itself, `inode.i_nlink` for
//! example, because the C shim names it as C does. Whether the native
//! backend will resolve such members the same way is still open, so a
//! program that relies on it may need changes when it moves there.

use core::marker::PhantomData;
use core::ptr::NonNull;

/// A kernel type that names `struct task_struct`.
///
/// # Safety
/// This type must represent the kernel's `struct task_struct`.
pub unsafe trait TaskType {}

#[doc(hidden)]
#[macro_export]
macro_rules! __task_type {
    (task_struct) => {
        // SAFETY: kernel_types! names this type after struct task_struct.
        unsafe impl $crate::kernel::TaskType for task_struct {}
    };
    ($other:ident) => {};
}

/// A pointer to a kernel object of type `T`, valid for the hook invocation
/// that received it (`'a`).
///
/// `Kptr` is not a reference: the program does not know the size or layout
/// of `T`, which only names the kernel type. The pointer is non-null.
/// Decode hook arguments as `Option<Kptr<T>>`
/// to handle null pointers.
#[repr(transparent)]
pub struct Kptr<'a, T> {
    ptr: NonNull<T>,
    scope: PhantomData<&'a T>,
}

impl<T> Clone for Kptr<'_, T> {
    #[inline(always)]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Kptr<'_, T> {}

impl<'a, T> Kptr<'a, T> {
    /// Wraps a raw kernel pointer.
    ///
    /// # Safety
    ///
    /// `ptr` must be non-null and point to a kernel object of type `T` that stays
    /// valid for `'a`, as a BTF-typed hook argument does for the duration of
    /// the hook.
    #[inline(always)]
    pub const unsafe fn from_raw(ptr: *const T) -> Self {
        Self {
            // SAFETY: the caller guarantees a non-null pointer.
            ptr: unsafe { NonNull::new_unchecked(ptr.cast_mut()) },
            scope: PhantomData,
        }
    }

    /// The raw pointer.
    #[inline(always)]
    pub const fn as_ptr(self) -> *const T {
        self.ptr.as_ptr().cast_const()
    }

    /// Reads a field if the running kernel's type has it, or returns
    /// `None`.
    ///
    /// The field is named through its type: `file.try_get(file::f_flags)`.
    /// For a pointer field, `None` also stands for a null pointer.
    #[inline(always)]
    pub fn try_get<F: FieldOf<T>>(self, field: F) -> Option<F::Value<'a>> {
        let _ = field;
        F::try_read(self)
    }
}

/// Names field `ID` of kernel type `T`, for [`Kptr::try_get`].
///
/// [`kernel_types!`](crate::kernel_types) defines one constant of this type
/// per field, `file::f_flags` for example. `ID` is [`field_id`] of the
/// field name.
pub struct Field<T, const ID: u64>(PhantomData<T>);

impl<T, const ID: u64> Field<T, ID> {
    #[doc(hidden)]
    #[inline(always)]
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<T, const ID: u64> Clone for Field<T, ID> {
    #[inline(always)]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T, const ID: u64> Copy for Field<T, ID> {}

/// A field of kernel type `T` that [`Kptr::try_get`] can read.
/// [`kernel_types!`](crate::kernel_types) implements it for each field.
pub trait FieldOf<T> {
    /// What a read of the field returns.
    type Value<'a>
    where
        T: 'a;

    /// Reads the field from `ptr`, or returns `None` when the running
    /// kernel's type has no such field.
    fn try_read<'a>(ptr: Kptr<'a, T>) -> Option<Self::Value<'a>>;
}

/// Identifies a field name in [`Field`]: its 64-bit FNV-1a hash.
///
/// Two fields of one type whose names hash the same would make
/// `kernel_types!` fail to compile with conflicting implementations,
/// never select the wrong field.
pub const fn field_id(name: &str) -> u64 {
    let bytes = name.as_bytes();
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    hash
}

/// Declares kernel types and the fields a program reads from them.
///
/// ```ignore
/// bpf_progs::kernel_types! {
///     struct file {
///         f_flags: u32,
///         f_inode: Kptr<inode>,
///     }
///     struct inode {
///         i_ino: u64,
///     }
/// }
/// ```
///
/// For each type the macro defines:
///
/// - a type with the kernel name (`file`), with no values, for
///   `Option<Kptr<file>>` in hook parameters;
/// - a constant per field (`file::f_flags`), for [`Kptr::try_get`];
/// - a method per field on `Kptr<file>` (`file.f_flags()`), from a trait
///   named like the type that the macro brings into scope.
///
/// The traits live in a hidden module of the module that invokes the macro,
/// so invoke it at most once per module, outside functions. A glob import
/// of that module (`use types::*;`) brings in the types and the field
/// methods. See the [module documentation](mod@crate::kernel) for what the reads
/// do.
#[macro_export]
macro_rules! kernel_types {
    ($($(#[$meta:meta])* $vis:vis struct $ty:ident { $($fields:tt)* })*) => {
        $crate::__core_backend!("kernel_types!");
        $($crate::__kernel_type!(@parse [$(#[$meta])* $vis $ty] [] $($fields)*);)*
        #[doc(hidden)]
        #[allow(non_camel_case_types)]
        mod __bpf_kernel_types {
            $($crate::__kernel_type!(@trait_parse [$ty] [] $($fields)*);)*
        }
        $(
            #[allow(unused_imports)]
            $vis use self::__bpf_kernel_types::$ty as _;
        )*
    };
}

/// Mark kernel type names declared by C typedefs instead of struct tags.
///
/// Declare the same names with [`kernel_types!`]. This tells the shim to
/// use the typedef spelling for field and embedded-member accessors.
#[macro_export]
macro_rules! kernel_typedefs {
    ($($name:ident),+ $(,)?) => {
        $crate::__core_backend!("kernel_typedefs!");
        $($crate::__core_record!("BPF_CORE_TYPEDEF_V1", ::core::stringify!($name));)+
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __kernel_type {
    // Normalize the fields to (name kind type), kind `val` or `ptr`.
    (@parse $head:tt [$($done:tt)*]) => {
        $crate::__kernel_type!(@emit $head $($done)*);
    };
    (@parse $head:tt [$($done:tt)*] $field:ident : Embed<$target:ident> $(, $($rest:tt)*)?) => {
        $crate::__kernel_type!(@parse $head [$($done)* ($field embed $target)] $($($rest)*)?);
    };
    (@parse $head:tt [$($done:tt)*] $field:ident : Addr $(, $($rest:tt)*)?) => {
        $crate::__kernel_type!(@parse $head [$($done)* ($field addr KernelAddr)] $($($rest)*)?);
    };
    (@parse $head:tt [$($done:tt)*] $field:ident : UserAddr $(, $($rest:tt)*)?) => {
        $crate::__kernel_type!(@parse $head [$($done)* ($field useraddr UserAddr)] $($($rest)*)?);
    };
    (@parse $head:tt [$($done:tt)*] $field:ident : Kptr<$target:ident> $(, $($rest:tt)*)?) => {
        $crate::__kernel_type!(@parse $head [$($done)* ($field ptr $target)] $($($rest)*)?);
    };
    (@parse $head:tt [$($done:tt)*] $field:ident : $vty:ident $(, $($rest:tt)*)?) => {
        $crate::__kernel_type!(@parse $head [$($done)* ($field val $vty)] $($($rest)*)?);
    };
    (@trait_parse $head:tt [$($done:tt)*]) => {
        $crate::__kernel_type!(@trait $head $($done)*);
    };
    (@trait_parse $head:tt [$($done:tt)*] $field:ident : Embed<$target:ident> $(, $($rest:tt)*)?) => {
        $crate::__kernel_type!(@trait_parse $head [$($done)* ($field embed $target)] $($($rest)*)?);
    };
    (@trait_parse $head:tt [$($done:tt)*] $field:ident : Addr $(, $($rest:tt)*)?) => {
        $crate::__kernel_type!(@trait_parse $head [$($done)* ($field addr KernelAddr)] $($($rest)*)?);
    };
    (@trait_parse $head:tt [$($done:tt)*] $field:ident : UserAddr $(, $($rest:tt)*)?) => {
        $crate::__kernel_type!(@trait_parse $head [$($done)* ($field useraddr UserAddr)] $($($rest)*)?);
    };
    (@trait_parse $head:tt [$($done:tt)*] $field:ident : Kptr<$target:ident> $(, $($rest:tt)*)?) => {
        $crate::__kernel_type!(@trait_parse $head [$($done)* ($field ptr $target)] $($($rest)*)?);
    };
    (@trait_parse $head:tt [$($done:tt)*] $field:ident : $vty:ident $(, $($rest:tt)*)?) => {
        $crate::__kernel_type!(@trait_parse $head [$($done)* ($field val $vty)] $($($rest)*)?);
    };

    // The type, its field constants, try_get support and probe records.
    (@emit [$(#[$meta:meta])* $vis:vis $ty:ident] $(($field:ident $kind:ident $fty:ident))*) => {
        $(#[$meta])*
        #[allow(non_camel_case_types)]
        $vis enum $ty {}
        $crate::__task_type!($ty);

        #[allow(non_upper_case_globals, dead_code)]
        impl $ty {
            $(
                #[doc = ::core::concat!("Field `", ::core::stringify!($field), "`, for `try_get`.")]
                pub const $field: $crate::kernel::Field<
                    $ty,
                    { $crate::kernel::field_id(::core::stringify!($field)) },
                > = $crate::kernel::Field::new();
            )*
        }

        $($crate::__kernel_type!(@field $ty $field $kind $fty);)*
    };
    (@field $ty:ident $field:ident val $fty:ident) => {
        $crate::__core_field_record!($ty, $field, ::core::stringify!($fty));
        impl $crate::kernel::FieldOf<$ty>
            for $crate::kernel::Field<$ty, { $crate::kernel::field_id(::core::stringify!($field)) }>
        {
            type Value<'a> = $fty;

            #[inline(always)]
            fn try_read<'a>(ptr: $crate::Kptr<'a, $ty>) -> ::core::option::Option<$fty> {
                let exists = $crate::__core_exists!($ty, $field);
                let read = $crate::__core_read!($ty, $field, $fty);
                // SAFETY: the accessors read one field of the object `ptr`
                // points to, which is valid for the hook invocation; the
                // verifier checks the access.
                unsafe {
                    if exists(ptr.as_ptr().cast()) != 0 {
                        ::core::option::Option::Some(read(ptr.as_ptr().cast()))
                    } else {
                        ::core::option::Option::None
                    }
                }
            }
        }
    };
    (@field $ty:ident $field:ident addr $fty:ident) => {
        $crate::__core_field_record!($ty, $field, "addr");
        impl $crate::kernel::FieldOf<$ty>
            for $crate::kernel::Field<$ty, { $crate::kernel::field_id(::core::stringify!($field)) }>
        {
            type Value<'a> = $crate::address::KernelAddr;

            #[inline(always)]
            fn try_read<'a>(ptr: $crate::Kptr<'a, $ty>) -> ::core::option::Option<$crate::address::KernelAddr> {
                let exists = $crate::__core_exists!($ty, $field);
                let read = $crate::__core_read!($ty, $field, u64);
                // SAFETY: as for a value field.
                unsafe {
                    if exists(ptr.as_ptr().cast()) != 0 {
                        ::core::option::Option::Some($crate::address::KernelAddr::new(read(ptr.as_ptr().cast())))
                    } else {
                        ::core::option::Option::None
                    }
                }
            }
        }
    };
    (@field $ty:ident $field:ident useraddr $fty:ident) => {
        $crate::__kernel_type!(@address_field $ty $field $crate::uprobe::UserAddr);
    };
    (@address_field $ty:ident $field:ident $address:ty) => {
        $crate::__core_field_record!($ty, $field, "addr");
        impl $crate::kernel::FieldOf<$ty>
            for $crate::kernel::Field<$ty, { $crate::kernel::field_id(::core::stringify!($field)) }>
        {
            type Value<'a> = $address;
            #[inline(always)]
            fn try_read<'a>(ptr: $crate::Kptr<'a, $ty>) -> ::core::option::Option<$address> {
                let exists = $crate::__core_exists!($ty, $field);
                let read = $crate::__core_read!($ty, $field, u64);
                unsafe {
                    if exists(ptr.as_ptr().cast()) != 0 {
                        ::core::option::Option::Some(<$address>::new(read(ptr.as_ptr().cast())))
                    } else {
                        ::core::option::Option::None
                    }
                }
            }
        }
    };
    (@field $ty:ident $field:ident embed $target:ident) => {
        $crate::__core_field_record!(
            $ty,
            $field,
            ::core::concat!("embed_", ::core::stringify!($target))
        );
        impl $crate::kernel::FieldOf<$ty>
            for $crate::kernel::Field<$ty, { $crate::kernel::field_id(::core::stringify!($field)) }>
        {
            type Value<'a> = $crate::Kptr<'a, $target>;

            #[inline(always)]
            fn try_read<'a>(
                ptr: $crate::Kptr<'a, $ty>,
            ) -> ::core::option::Option<$crate::Kptr<'a, $target>> {
                let exists = $crate::__core_exists!($ty, $field);
                let read = $crate::__core_read!($ty, $field, *const ::core::ffi::c_void);
                // SAFETY: the accessor returns the address of a member
                // inside the object `ptr` points to, valid as long as it.
                unsafe {
                    if exists(ptr.as_ptr().cast()) == 0 {
                        return ::core::option::Option::None;
                    }
                    ::core::option::Option::Some($crate::Kptr::from_raw(
                        read(ptr.as_ptr().cast()).cast::<$target>(),
                    ))
                }
            }
        }
    };
    (@field $ty:ident $field:ident ptr $target:ident) => {
        $crate::__core_field_record!(
            $ty,
            $field,
            ::core::concat!("ptr_", ::core::stringify!($target))
        );
        impl $crate::kernel::FieldOf<$ty>
            for $crate::kernel::Field<$ty, { $crate::kernel::field_id(::core::stringify!($field)) }>
        {
            type Value<'a> = $crate::Kptr<'a, $target>;

            #[inline(always)]
            fn try_read<'a>(
                ptr: $crate::Kptr<'a, $ty>,
            ) -> ::core::option::Option<$crate::Kptr<'a, $target>> {
                let exists = $crate::__core_exists!($ty, $field);
                let read = $crate::__core_read!($ty, $field, *const ::core::ffi::c_void);
                // SAFETY: as for a value field. The pointer read is a kernel
                // pointer of the declared type, valid for the invocation.
                unsafe {
                    if exists(ptr.as_ptr().cast()) == 0 {
                        return ::core::option::Option::None;
                    }
                    let value = read(ptr.as_ptr().cast()).cast::<$target>();
                    if value.is_null() {
                        ::core::option::Option::None
                    } else {
                        ::core::option::Option::Some($crate::Kptr::from_raw(value))
                    }
                }
            }
        }
    };

    // The field methods on Kptr<T>, in the hidden module.
    (@trait [$ty:ident] $(($field:ident $kind:ident $fty:ident))*) => {
        /// Field reads on a `Kptr` to this kernel type.
        pub trait $ty<'a> {
            $($crate::__kernel_type!(@sig $field $kind $fty);)*
        }

        impl<'a> $ty<'a> for $crate::Kptr<'a, super::$ty> {
            $($crate::__kernel_type!(@method $ty $field $kind $fty);)*
        }
    };
    (@sig $field:ident val $fty:ident) => {
        #[doc = ::core::concat!("Reads `", ::core::stringify!($field), "`.")]
        fn $field(self) -> $fty;
    };
    (@sig $field:ident addr $fty:ident) => {
        #[doc = ::core::concat!("Reads address `", ::core::stringify!($field), "` as a kernel address.")]
        fn $field(self) -> $crate::address::KernelAddr;
    };
    (@sig $field:ident useraddr $fty:ident) => {
        fn $field(self) -> $crate::uprobe::UserAddr;
    };
    (@sig $field:ident embed $target:ident) => {
        #[doc = ::core::concat!("The address of embedded member `", ::core::stringify!($field), "`.")]
        fn $field(self) -> $crate::Kptr<'a, super::$target>;
    };
    (@sig $field:ident ptr $target:ident) => {
        #[doc = ::core::concat!("Reads pointer `", ::core::stringify!($field), "`; `None` when null.")]
        fn $field(self) -> ::core::option::Option<$crate::Kptr<'a, super::$target>>;
    };
    (@method $ty:ident $field:ident val $fty:ident) => {
        #[inline(always)]
        fn $field(self) -> $fty {
            let read = $crate::__core_read!($ty, $field, $fty);
            // SAFETY: the accessor reads one field of the object `self`
            // points to, which is valid for the hook invocation; the
            // verifier checks the access.
            unsafe { read(self.as_ptr().cast()) }
        }
    };
    (@method $ty:ident $field:ident addr $fty:ident) => {
        #[inline(always)]
        fn $field(self) -> $crate::address::KernelAddr {
            let read = $crate::__core_read!($ty, $field, u64);
            // SAFETY: as for a value field.
            $crate::address::KernelAddr::new(unsafe { read(self.as_ptr().cast()) })
        }
    };
    (@method $ty:ident $field:ident useraddr $fty:ident) => {
        #[inline(always)]
        fn $field(self) -> $crate::uprobe::UserAddr {
            let read = $crate::__core_read!($ty, $field, u64);
            $crate::uprobe::UserAddr::new(unsafe { read(self.as_ptr().cast()) })
        }
    };
    (@method $ty:ident $field:ident embed $target:ident) => {
        #[inline(always)]
        fn $field(self) -> $crate::Kptr<'a, super::$target> {
            let read = $crate::__core_read!($ty, $field, *const ::core::ffi::c_void);
            // SAFETY: the address of a member of the object `self` points
            // to, valid as long as it; the verifier checks reads through it.
            unsafe { $crate::Kptr::from_raw(read(self.as_ptr().cast()).cast::<super::$target>()) }
        }
    };
    (@method $ty:ident $field:ident ptr $target:ident) => {
        #[inline(always)]
        fn $field(self) -> ::core::option::Option<$crate::Kptr<'a, super::$target>> {
            let read = $crate::__core_read!($ty, $field, *const ::core::ffi::c_void);
            // SAFETY: as for a value field. The pointer read is a kernel
            // pointer of the declared type, valid for the invocation.
            let value = unsafe { read(self.as_ptr().cast()) }.cast::<super::$target>();
            if value.is_null() {
                ::core::option::Option::None
            } else {
                // SAFETY: a non-null kernel pointer of the declared type.
                ::core::option::Option::Some(unsafe { $crate::Kptr::from_raw(value) })
            }
        }
    };
}

#[cfg(all(test, bpf_core_shim))]
mod address_field_tests {
    crate::kernel_types! {
        struct address_fields {
            kernel: Addr,
            user: UserAddr,
        }
    }

    #[test]
    fn generated_fields_have_address_space_types() {
        fn check<'a>(p: crate::Kptr<'a, address_fields>) {
            let _: crate::address::KernelAddr = p.kernel();
            let _: crate::uprobe::UserAddr = p.user();
            let _: Option<crate::address::KernelAddr> = p.try_get(address_fields::kernel);
            let _: Option<crate::uprobe::UserAddr> = p.try_get(address_fields::user);
        }
        let _ = check;
    }
}

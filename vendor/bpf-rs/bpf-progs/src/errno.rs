// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Kernel error numbers.
//!
//! The kernel returns errors as negative numbers (`-EPERM`). [`Errno`] holds
//! the positive number, and [`Errno::check`] turns a raw return value into a
//! [`Result`].

/// The largest error number, as the kernel's `MAX_ERRNO`.
pub const MAX_ERRNO: i32 = 4095;

/// A kernel error number, stored positive (`EPERM` is 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Errno(i32);

/// A result whose error is a kernel error number.
pub type Result<T = ()> = core::result::Result<T, Errno>;

macro_rules! errnos {
    ($($(#[$doc:meta])* $name:ident = $value:expr;)*) => {
        impl Errno {
            $($(#[$doc])* pub const $name: Errno = Errno($value);)*
        }
        $($(#[$doc])* pub const $name: Errno = Errno::$name;)*
    };
}

// Values from include/uapi/asm-generic/errno-base.h and errno.h, the same
// on every architecture BPF programs run on.
errnos! {
    /// Operation not permitted.
    EPERM = 1;
    /// No such file or directory.
    ENOENT = 2;
    /// No such process.
    ESRCH = 3;
    /// Interrupted system call.
    EINTR = 4;
    /// I/O error.
    EIO = 5;
    /// No such device or address.
    ENXIO = 6;
    /// Argument list too long.
    E2BIG = 7;
    /// Bad file number.
    EBADF = 9;
    /// Try again.
    EAGAIN = 11;
    /// Out of memory.
    ENOMEM = 12;
    /// Permission denied.
    EACCES = 13;
    /// Bad address.
    EFAULT = 14;
    /// Device or resource busy.
    EBUSY = 16;
    /// File exists.
    EEXIST = 17;
    /// No such device.
    ENODEV = 19;
    /// Not a directory.
    ENOTDIR = 20;
    /// Is a directory.
    EISDIR = 21;
    /// Invalid argument.
    EINVAL = 22;
    /// No space left on device.
    ENOSPC = 28;
    /// Read-only file system.
    EROFS = 30;
    /// Result out of range.
    ERANGE = 34;
    /// Function not implemented.
    ENOSYS = 38;
    /// No data available.
    ENODATA = 61;
    /// Value too large for defined data type.
    EOVERFLOW = 75;
    /// Operation not supported.
    EOPNOTSUPP = 95;
    /// Connection refused.
    ECONNREFUSED = 111;
}

impl Errno {
    /// Makes an `Errno` from a positive error number. Returns `None` for a
    /// number outside `1..=MAX_ERRNO`.
    #[inline(always)]
    pub const fn new(errno: i32) -> Option<Self> {
        if errno >= 1 && errno <= MAX_ERRNO {
            Some(Self(errno))
        } else {
            None
        }
    }

    /// The positive error number.
    #[inline(always)]
    pub const fn get(self) -> i32 {
        self.0
    }

    /// The value the kernel expects back: the negated error number.
    #[inline(always)]
    pub const fn to_ret(self) -> i32 {
        -self.0
    }

    /// Splits a raw kernel return value into a result. Values from
    /// `-MAX_ERRNO` to -1 are errors, as the kernel's `IS_ERR_VALUE`; any
    /// other value, including other negative ones, is returned as `Ok`.
    #[inline(always)]
    pub fn check<T: RawRet>(ret: T) -> Result<T> {
        let wide = ret.widen();
        if wide < 0 && wide >= -(MAX_ERRNO as i64) {
            Err(Errno(-wide as i32))
        } else {
            Ok(ret)
        }
    }
}

/// A signed integer a kernel function or helper returns. Implemented for
/// `i32` and `i64`.
pub trait RawRet: Copy + sealed::Sealed {
    #[doc(hidden)]
    fn widen(self) -> i64;
}

impl RawRet for i32 {
    #[inline(always)]
    fn widen(self) -> i64 {
        self as i64
    }
}

impl RawRet for i64 {
    #[inline(always)]
    fn widen(self) -> i64 {
        self
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for i32 {}
    impl Sealed for i64 {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_splits_errors() {
        assert_eq!(Errno::check(0i32), Ok(0));
        assert_eq!(Errno::check(7i64), Ok(7));
        assert_eq!(Errno::check(-1i32), Err(EPERM));
        assert_eq!(Errno::check(-22i64), Err(EINVAL));
        assert_eq!(Errno::check(-4095i32), Err(Errno::new(4095).unwrap()));
        assert_eq!(Errno::check(-4096i32), Ok(-4096));
        assert_eq!(Errno::check(i64::MIN), Ok(i64::MIN));
        assert_eq!(Errno::check(i32::MIN), Ok(i32::MIN));
    }

    #[test]
    fn new_and_ret() {
        assert_eq!(Errno::new(0), None);
        assert_eq!(Errno::new(4096), None);
        assert_eq!(Errno::new(-1), None);
        assert_eq!(Errno::new(1), Some(EPERM));
        assert_eq!(EACCES.get(), 13);
        assert_eq!(EPERM.to_ret(), -1);
        assert_eq!(Errno::EOPNOTSUPP.to_ret(), -95);
    }
}

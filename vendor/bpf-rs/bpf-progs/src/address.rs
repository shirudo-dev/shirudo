// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Bounded reads of kernel addresses.

use crate::Pod;
use core::ffi::c_void;

/// An address in kernel memory, read through probe helpers rather than Rust
/// references. It may be null or refer to memory that cannot be read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct KernelAddr(u64);

impl KernelAddr {
    /// Constructs a kernel address from a kernel pointer value.
    pub const fn new(address: u64) -> Self {
        Self(address)
    }

    /// Adds a byte offset, wrapping as an unsigned address.
    pub const fn wrapping_add(self, offset: u64) -> Self {
        Self(self.0.wrapping_add(offset))
    }

    /// Copies a value, or returns `None` when the kernel reports a fault.
    #[inline(always)]
    pub fn probe_read<T: Pod>(self) -> Option<T> {
        const {
            assert!(core::mem::size_of::<T>() <= u32::MAX as usize);
        }
        let mut out = core::mem::MaybeUninit::<T>::zeroed();
        // SAFETY: the helper writes at most the size of `out`, and the
        // kernel checks the source. Every bit pattern of T is valid.
        #[cfg(not(test))]
        let ret = unsafe {
            crate::helpers::raw::bpf_probe_read_kernel(
                out.as_mut_ptr().cast(),
                core::mem::size_of::<T>() as u32,
                self.0 as usize as *const c_void,
            )
        };
        #[cfg(test)]
        let ret = unsafe {
            tests::read_kernel(
                out.as_mut_ptr().cast(),
                core::mem::size_of::<T>() as u32,
                self.0,
            )
        };
        if ret == 0 {
            // SAFETY: the helper initialized the complete value and T is Pod.
            Some(unsafe { out.assume_init() })
        } else {
            None
        }
    }

    /// Copies `len` bytes into `out`, or returns false on a fault or when
    /// `len` exceeds the fixed-size destination.
    #[inline(always)]
    pub fn probe_read_bytes<const N: usize>(self, out: &mut [u8; N], len: u32) -> bool {
        const {
            assert!(N <= u32::MAX as usize);
        }
        if len as usize > N {
            return false;
        }
        if len == 0 {
            return true;
        }
        // SAFETY: len is bounded by the destination and the helper checks
        // the source address.
        #[cfg(not(test))]
        let ret = unsafe {
            crate::helpers::raw::bpf_probe_read_kernel(
                out.as_mut_ptr().cast(),
                len,
                self.0 as usize as *const c_void,
            )
        };
        #[cfg(test)]
        let ret = unsafe { tests::read_kernel(out.as_mut_ptr().cast(), len, self.0) };
        ret == 0
    }

    /// Copies a NUL-terminated string into `out`. Returns the number of
    /// bytes copied including the terminator, or `None` on failure. The
    /// kernel truncates longer strings and terminates the copied result.
    #[inline(always)]
    pub fn probe_read_str<const N: usize>(self, out: &mut [u8; N]) -> Option<usize> {
        read_str(out, self.0, false)
    }
}

#[inline(always)]
pub(crate) fn read_str<const N: usize>(
    out: &mut [u8; N],
    address: u64,
    user: bool,
) -> Option<usize> {
    const {
        assert!(N <= u32::MAX as usize);
    }
    if N == 0 {
        return None;
    }
    // SAFETY: `out` supplies N writable bytes and the helper checks the
    // source address. The buffer remains initialized on error.
    #[cfg(not(test))]
    let ret = unsafe {
        if user {
            crate::helpers::raw::bpf_probe_read_user_str(
                out.as_mut_ptr().cast(),
                N as u32,
                address as usize as *const c_void,
            )
        } else {
            crate::helpers::raw::bpf_probe_read_kernel_str(
                out.as_mut_ptr().cast(),
                N as u32,
                address as usize as *const c_void,
            )
        }
    };
    #[cfg(test)]
    let ret = unsafe { tests::read_string(out.as_mut_ptr(), N as u32, address, user) };
    if ret > 0 && ret as u64 <= N as u64 {
        Some(ret as usize)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) unsafe fn read_kernel(dst: *mut c_void, size: u32, address: u64) -> i64 {
        if address != 0x1234 || size != 2 {
            return -1;
        }
        unsafe { dst.cast::<u16>().write_unaligned(0x5678) };
        0
    }

    pub(super) unsafe fn read_string(dst: *mut u8, size: u32, address: u64, user: bool) -> i64 {
        if address != if user { 0x5678 } else { 0x1234 } || size < 2 {
            return -1;
        }
        unsafe {
            dst.write(b'a');
            dst.add(1).write(0);
        }
        2
    }

    #[test]
    fn kernel_reads_report_faults() {
        assert_eq!(KernelAddr::new(0x1234).probe_read::<u16>(), Some(0x5678));
        assert_eq!(KernelAddr::new(0).probe_read::<u16>(), None);
        assert_eq!(KernelAddr::new(0x1234).probe_read::<u32>(), None);
        let mut bytes = [0; 2];
        assert!(KernelAddr::new(0x1234).probe_read_bytes(&mut bytes, 2));
        assert!(!KernelAddr::new(0x1234).probe_read_bytes(&mut bytes, 3));
        assert!(!KernelAddr::new(0).probe_read_bytes(&mut bytes, 2));
    }

    #[test]
    fn strings_are_bounded_and_address_spaces_stay_distinct() {
        let mut out = [0; 3];
        assert_eq!(KernelAddr::new(0x1234).probe_read_str(&mut out), Some(2));
        assert_eq!(&out[..2], b"a\0");
        assert_eq!(
            crate::uprobe::UserAddr::new(0x1234).probe_read_str(&mut out),
            None
        );
        assert_eq!(
            crate::uprobe::UserAddr::new(0x5678).probe_read_str(&mut out),
            Some(2)
        );
        assert_eq!(KernelAddr::new(0x1234).probe_read_str(&mut []), None);
    }
}

// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! x86-64 uprobe context and user-space addresses.
//!
//! The register layout and calling convention are those of Linux x86-64.
//! A user address is an integer in the probed process, not a Rust or kernel
//! pointer. The kernel's probe-read helper copies it without dereferencing it
//! in Rust. Each read is a separate observation of mutable user memory.

use crate::Pod;
use core::ffi::c_void;

/// An address in the current task's user address space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct UserAddr(u64);

impl UserAddr {
    /// Constructs an address from a register or another user-space value.
    pub const fn new(address: u64) -> Self {
        Self(address)
    }
    /// Returns the numerical address, without dereferencing it.
    pub const fn address(self) -> u64 {
        self.0
    }
    /// Adds a byte offset, wrapping as an unsigned address.
    pub const fn wrapping_add(self, offset: u64) -> Self {
        Self(self.0.wrapping_add(offset))
    }
    /// Copies a bounded NUL-terminated string, returning its length including
    /// the terminator, or `None` on a fault. Longer strings are truncated.
    #[inline(always)]
    pub fn probe_read_str<const N: usize>(self, out: &mut [u8; N]) -> Option<usize> {
        crate::address::read_str(out, self.0, true)
    }
    /// Copies a value from the current task, or returns `None` on a fault.
    #[inline(always)]
    pub fn probe_read<T: Pod>(self) -> Option<T> {
        self.read()
    }
    /// Copies a value from the current task, or returns `None` on a fault.
    #[inline(always)]
    pub fn read<T: Pod>(self) -> Option<T> {
        const {
            assert!(core::mem::size_of::<T>() <= u32::MAX as usize);
        }
        let mut out = core::mem::MaybeUninit::<T>::zeroed();
        // SAFETY: the helper writes exactly size_of::<T>() bytes to out and
        // checks the user address. Pod makes every output bit pattern valid.
        #[cfg(not(test))]
        let rc = unsafe {
            crate::helpers::raw::bpf_probe_read_user(
                out.as_mut_ptr().cast(),
                core::mem::size_of::<T>() as u32,
                self.0 as usize as *const c_void,
            )
        };
        #[cfg(test)]
        let rc = unsafe {
            tests::read_user(
                out.as_mut_ptr().cast(),
                core::mem::size_of::<T>() as u32,
                self.0,
            )
        };
        if rc == 0 {
            Some(unsafe { out.assume_init() })
        } else {
            None
        }
    }
}

/// The saved registers of an x86-64 uprobe invocation.
///
/// The register methods use the System V function calling convention. A
/// program that changes registers must know the target instruction and ABI;
/// changing the instruction pointer can crash the probed process.
pub struct X86Context(*mut u64);

impl X86Context {
    /// Wraps the kernel's uprobe context.
    ///
    /// # Safety
    /// `ctx` must be the writable x86-64 uprobe context for this invocation.
    pub unsafe fn from_raw(ctx: *mut u64) -> Self {
        Self(ctx)
    }
    #[inline(always)]
    fn reg(&self, slot: usize) -> u64 {
        // SAFETY: the caller of from_raw supplies the pt_regs context.
        unsafe { self.0.add(slot).read() }
    }
    #[inline(always)]
    fn set_reg(&mut self, slot: usize, value: u64) {
        // SAFETY: the caller of from_raw supplies the writable pt_regs.
        unsafe { self.0.add(slot).write(value) }
    }
    /// The first six integer or pointer arguments, in ABI order.
    #[inline(always)]
    pub fn arg1(&self) -> u64 {
        self.reg(14)
    }
    #[inline(always)]
    pub fn arg2(&self) -> u64 {
        self.reg(13)
    }
    #[inline(always)]
    pub fn arg3(&self) -> u64 {
        self.reg(12)
    }
    #[inline(always)]
    pub fn arg4(&self) -> u64 {
        self.reg(11)
    }
    #[inline(always)]
    pub fn arg5(&self) -> u64 {
        self.reg(9)
    }
    #[inline(always)]
    pub fn arg6(&self) -> u64 {
        self.reg(8)
    }
    /// Sets the function's return register.
    #[inline(always)]
    pub fn set_return(&mut self, value: u64) {
        self.set_reg(10, value);
    }
    /// Advances the saved instruction pointer by a byte offset.
    #[inline(always)]
    pub fn advance_ip(&mut self, bytes: u64) {
        self.set_reg(16, self.reg(16).wrapping_add(bytes));
    }
}

/// Defines an x86-64 uprobe at a path and symbol or file offset.
#[macro_export]
macro_rules! uprobe_x86 {
    ($target:literal, fn $name:ident ($ctx:ident : &mut X86Context) $body:block) => {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = concat!("uprobe/", $target))]
        pub unsafe extern "C" fn $name(raw: *mut u64) -> i64 {
            #[inline(always)]
            fn body($ctx: &mut $crate::uprobe::X86Context) $body
            // SAFETY: the kernel passes an x86-64 uprobe context.
            let mut context = unsafe { $crate::uprobe::X86Context::from_raw(raw) };
            body(&mut context);
            0
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) unsafe fn read_user(dst: *mut c_void, size: u32, address: u64) -> i64 {
        if address != 0x1234 || size != 2 {
            return -1;
        }
        // SAFETY: the test asks for a u16 and the caller supplies its output.
        unsafe { dst.cast::<u16>().write(0x5678) };
        0
    }

    #[test]
    fn user_read_copies_value_and_reports_fault() {
        assert_eq!(UserAddr::new(0x1234).read::<u16>(), Some(0x5678));
        assert_eq!(UserAddr::new(0).read::<u16>(), None);
        assert_eq!(UserAddr::new(0x1234).read::<u32>(), None);
    }

    crate::uprobe_x86!(
        "/bin/test:0x10",
        fn test_probe(ctx: &mut X86Context) {
            assert_eq!(
                (
                    ctx.arg1(),
                    ctx.arg2(),
                    ctx.arg3(),
                    ctx.arg4(),
                    ctx.arg5(),
                    ctx.arg6()
                ),
                (14, 13, 12, 11, 9, 8)
            );
            ctx.set_return(42);
            ctx.advance_ip(7);
        }
    );
    #[test]
    fn registers_follow_x86_pt_regs_and_sysv_abi() {
        let mut regs = [0u64; 21];
        for (i, reg) in regs.iter_mut().enumerate() {
            *reg = i as u64;
        }
        assert_eq!(unsafe { test_probe(regs.as_mut_ptr()) }, 0);
        assert_eq!(regs[10], 42);
        assert_eq!(regs[16], 23);
    }
    #[test]
    fn user_address_arithmetic_wraps() {
        assert_eq!(UserAddr::new(u64::MAX).wrapping_add(2).address(), 1);
    }
}

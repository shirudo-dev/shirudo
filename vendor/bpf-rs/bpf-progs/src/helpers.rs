// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! BPF helpers.
//!
//! [`raw`] has every helper the libbpf headers know, called by ID and
//! unsafe. The functions here wrap the common ones that cannot misuse
//! memory. Whether a program may call a helper is up to the verifier,
//! which knows the program type.

pub mod raw;

/// Nanoseconds since boot, not counting suspend (`bpf_ktime_get_ns`).
#[inline(always)]
pub fn ktime_get_ns() -> u64 {
    // SAFETY: takes no arguments.
    unsafe { raw::bpf_ktime_get_ns() }
}

/// Nanoseconds since boot, including suspend (`bpf_ktime_get_boot_ns`).
#[inline(always)]
pub fn ktime_get_boot_ns() -> u64 {
    // SAFETY: takes no arguments.
    unsafe { raw::bpf_ktime_get_boot_ns() }
}

/// The current task's thread group ID in the upper 32 bits and its thread
/// ID in the lower 32 bits (`bpf_get_current_pid_tgid`).
#[inline(always)]
pub fn get_current_pid_tgid() -> u64 {
    // SAFETY: takes no arguments.
    unsafe { raw::bpf_get_current_pid_tgid() }
}

/// A token selecting the task running the current BPF program.
///
/// Operations using this token obtain the current task at the time of the
/// operation. The token contains no pointer and cannot be used to address a
/// different task.
#[derive(Clone, Copy)]
pub struct CurrentTask(());

/// Selects the task running the current BPF program.
#[inline(always)]
pub const fn current_task() -> CurrentTask {
    CurrentTask(())
}

/// The ID of the CPU the program runs on (`bpf_get_smp_processor_id`).
#[inline(always)]
pub fn get_smp_processor_id() -> u32 {
    // SAFETY: takes no arguments.
    unsafe { raw::bpf_get_smp_processor_id() }
}

/// A pseudo-random number, not suitable for cryptography
/// (`bpf_get_prandom_u32`).
#[inline(always)]
pub fn get_prandom_u32() -> u32 {
    // SAFETY: takes no arguments.
    unsafe { raw::bpf_get_prandom_u32() }
}

/// Writes to the trace pipe with `bpf_trace_printk`. Use
/// [`printk!`](crate::printk), which builds the format string.
///
/// `fmt` must end with a NUL byte. The kernel checks the format against the
/// arguments and returns a negative error when they do not match.
#[doc(hidden)]
#[inline(always)]
pub fn trace_printk(fmt: &'static [u8], a: u64, b: u64, c: u64) -> i64 {
    // The helper is variadic in C. The BPF calling convention passes every
    // argument in a register, so a fixed-arity pointer with all three
    // optional arguments is the same call; the kernel reads only those the
    // format uses.
    let f: unsafe extern "C" fn(*const u8, u32, u64, u64, u64) -> i64 =
        // SAFETY: helper 6 is bpf_trace_printk.
        unsafe { core::mem::transmute(raw::BPF_FUNC_trace_printk as usize) };
    // SAFETY: the kernel reads `fmt.len()` bytes from `fmt` and validates
    // the format.
    unsafe { f(fmt.as_ptr(), fmt.len() as u32, a, b, c) }
}

/// Prints to `/sys/kernel/tracing/trace_pipe`, like libbpf's `bpf_printk`.
///
/// Takes a format string literal in the kernel's `printk` syntax and up to
/// three integer arguments, each converted with `as u64`. Returns the
/// helper's result as `i64`. The program must have a GPL-compatible
/// license.
///
/// ```ignore
/// bpf_progs::printk!("pid %d on cpu %u\n", pid, cpu);
/// ```
#[macro_export]
macro_rules! printk {
    ($fmt:literal $(, $arg:expr)* $(,)?) => {{
        static FMT: [u8; ::core::concat!($fmt, "\0").len()] =
            $crate::__private::str_bytes(::core::concat!($fmt, "\0"));
        let args: &[u64] = &[$(($arg) as u64),*];
        const _: () = ::core::assert!(
            <[&str]>::len(&[$(::core::stringify!($arg)),*]) <= 3,
            "printk! takes at most three arguments"
        );
        let arg = |i: usize| if i < args.len() { args[i] } else { 0 };
        $crate::helpers::trace_printk(&FMT, arg(0), arg(1), arg(2))
    }};
}

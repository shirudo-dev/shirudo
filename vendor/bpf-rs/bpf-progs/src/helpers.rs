// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! BPF helpers.
//!
//! [`raw`] has every helper the libbpf headers know, called by ID and
//! unsafe. The functions here wrap the common ones that cannot misuse
//! memory. Whether a program may call a helper is up to the verifier,
//! which knows the program type.

pub mod raw;

/// Whether a `bpf_loop!` callback continues or stops.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoopControl {
    /// Run the next iteration.
    Continue,
    /// Stop the loop.
    Break,
}

/// Run a typed callback through `bpf_loop`.
///
/// The callback is a function taking `(u32, &mut T)` and returning
/// [`LoopControl`]. The kernel calls it synchronously, at most `count`
/// times, with indices starting at zero. The result is the helper's raw
/// return value: the number of iterations or a negative error.
///
/// ```ignore
/// fn visit(i: u32, sum: &mut u32) -> bpf_progs::helpers::LoopControl {
///     *sum += i;
///     bpf_progs::helpers::LoopControl::Continue
/// }
/// let mut sum = 0u32;
/// let result = bpf_progs::bpf_loop!(10, &mut sum, visit, u32);
/// ```
///
/// The callback must be a named function, so the verifier sees a direct
/// call. `T` must be the type of the mutable context passed as argument.
#[macro_export]
macro_rules! bpf_loop {
    ($count:expr, $context:expr, $callback:path, $context_type:ty $(,)?) => {{
        unsafe extern "C" fn invoke(index: u32, context: *mut ::core::ffi::c_void) -> i64 {
            // SAFETY: the helper calls synchronously with the pointer to the
            // context supplied below, and never invokes the callback in parallel.
            let context = unsafe { &mut *context.cast::<$context_type>() };
            match $callback(index, context) {
                $crate::helpers::LoopControl::Continue => 0,
                $crate::helpers::LoopControl::Break => 1,
            }
        }
        let count = $count;
        let context: &mut $context_type = $context;
        // SAFETY: invoke has the helper's callback ABI, and context remains
        // exclusively borrowed until the synchronous helper call returns.
        unsafe {
            $crate::helpers::__loop_call(
                count,
                invoke,
                (context as *mut $context_type).cast(),
            )
        }
    }};
}

/// Calls `bpf_loop` with a typed callback ABI.
///
/// # Safety
/// The callback and context must remain valid until the helper returns.
#[doc(hidden)]
#[inline(always)]
#[cfg(not(test))]
pub unsafe fn __loop_call(
    count: u32,
    callback: unsafe extern "C" fn(u32, *mut core::ffi::c_void) -> i64,
    context: *mut core::ffi::c_void,
) -> i64 {
    // SAFETY: the caller supplies the callback and context expected by the helper.
    unsafe { raw::bpf_loop(count, callback as *mut core::ffi::c_void, context, 0) }
}

#[cfg(test)]
#[doc(hidden)]
pub unsafe fn __loop_call(
    count: u32,
    callback: unsafe extern "C" fn(u32, *mut core::ffi::c_void) -> i64,
    context: *mut core::ffi::c_void,
) -> i64 {
    if count > 1 << 23 {
        return -7;
    }
    for index in 0..count {
        // SAFETY: the caller supplies the callback and its context.
        if unsafe { callback(index, context) } != 0 {
            return i64::from(index) + 1;
        }
    }
    i64::from(count)
}

#[cfg(test)]
mod loop_tests {
    use super::LoopControl;

    fn sum(index: u32, state: &mut (u32, u32)) -> LoopControl {
        state.0 += index;
        if index == state.1 {
            LoopControl::Break
        } else {
            LoopControl::Continue
        }
    }

    #[test]
    fn callback_updates_context_and_can_stop() {
        let mut state = (0, 3);
        assert_eq!(crate::bpf_loop!(10, &mut state, sum, (u32, u32)), 4);
        assert_eq!(state.0, 6);
        assert_eq!(crate::bpf_loop!(0, &mut state, sum, (u32, u32)), 0);
        assert_eq!(crate::bpf_loop!(1 << 24, &mut state, sum, (u32, u32)), -7);
        assert_eq!(crate::bpf_loop!(state.1, &mut state, sum, (u32, u32)), 3);
    }
}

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

impl CurrentTask {
    /// Obtains the current task for the duration of this RCU guard.
    #[inline(always)]
    pub fn as_kptr<'a, T: crate::kernel::TaskType>(
        self,
        _guard: &'a crate::iter::RcuGuard,
    ) -> crate::Kptr<'a, T> {
        // SAFETY: this helper returns the running task, which remains live
        // for the program invocation; T names struct task_struct.
        unsafe { crate::Kptr::from_raw(raw::bpf_get_current_task_btf().cast()) }
    }
}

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

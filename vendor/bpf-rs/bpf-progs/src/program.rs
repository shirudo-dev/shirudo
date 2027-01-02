// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Program-wide items: the license and the panic handler.
//!
//! # Panic handler
//!
//! With the `panic-handler` feature (on by default), the crate provides the
//! `#[panic_handler]` when built for a BPF target. A BPF program cannot
//! unwind or abort, so the handler loops forever (`loop {}`). Rust defines
//! that loop, unlike telling the compiler that a panic cannot happen,
//! which would make a panic that can happen undefined behavior.
//!
//! A program with a panic path that the optimizer cannot remove does not
//! load. Such a path calls `core`'s panic functions, which LLVM emits as
//! cold functions in `.text.unlikely.`: libbpf refuses that section
//! ("program ... is static and not supported"). Placed anywhere else, the
//! verifier would refuse them for ending in a call that does not return,
//! and on a path it explores, for the handler's infinite loop. A panic that
//! inlines fully into the program fails verification only on a path the
//! verifier cannot rule out.
//!
//! So an index such as `table[i]` loads only when the optimizer proves the
//! bounds check redundant. Write fallible steps with `Option` and `Result`
//! (`table.get(i)`), never `unwrap()` or indexing that can fail.
//!
//! The kernel's BPF exceptions (`bpf_throw`) could end a program at a
//! panic instead. They load on x86-64 and arm64 in fentry, fexit, LSM and
//! `tp_btf` programs, but riscv64's JIT does not support them, the
//! program needs a GPL-compatible license, and the CO-RE shim's kfunc
//! records cannot yet declare a function that returns `void`.
//!
//! To provide another handler, turn the feature off: in Cargo with
//! `default-features = false`, with plain rustc by leaving out
//! `--cfg 'feature="panic-handler"'`.

/// Emits the program's license into the `license` section.
///
/// The kernel reads it to decide whether the program may call GPL-only
/// helpers. Use a string the kernel accepts as GPL-compatible, such as
/// `"GPL"` or `"Dual BSD/GPL"`, when the program needs those helpers.
///
/// ```ignore
/// bpf_progs::license!("Dual BSD/GPL");
/// ```
#[macro_export]
macro_rules! license {
    ($license:literal) => {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = "license")]
        pub static LICENSE: [u8; ::core::concat!($license, "\0").len()] =
            $crate::__private::str_bytes(::core::concat!($license, "\0"));
    };
}

#[cfg(all(feature = "panic-handler", target_arch = "bpf"))]
#[panic_handler]
#[allow(clippy::empty_loop)]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    // The verifier rejects the program if this loop is reachable; see the
    // module documentation.
    loop {}
}

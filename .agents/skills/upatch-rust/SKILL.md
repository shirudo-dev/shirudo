---
name: upatch-rust
description: Writes and builds Rust BPF upatches. Use with the upatch skill when working on a Rust upatch.
paths:
  - upatches/**/*.bpf.rs
---

# Rust upatches

Follow the upatch skill for attach kinds, fmod_ret rules, target kernels,
cost, build and sign, Beefile, publish and load. This skill covers what
differs for Rust.

Write a `#![no_std]` Rust crate root ending in `.bpf.rs`. Run
`shirudo build <name>.bpf.rs`. The helper uses the pinned rustup
toolchain unless it was built with `SHIRUDO_RUSTC_PATH`. Use
`--rust-sysroot <dir>` to override the sysroot. For Cargo dependencies
or Clang CO-RE accessors, compile and link the object first and pass the
`.bpf.o` to the same command.

The two `cve-2026-31431-af-alg-block` sources under
`upatches/kernel-cve/` show the hook entry and license section in each
language. Emit `Dual BSD/GPL` in the object's `license` section.

Use CO-RE relocations for kernel field access. The Rust example
`testing/fixtures/noatime.bpf.rs` calls the accessor in
`testing/fixtures/noatime-shim.bpf.c` so clang emits the relocation for
`file.f_flags`. BTF describes the types. The relocation identifies the
instruction whose offset the loader adjusts.

`shirudo build` selects BPF v4 and disables jump tables for Rust, so
the whole v4 instruction set is there.

For a standalone Rust crate, set `source = "guard.bpf.rs"` in an
`[[upatches]]` table. Pass `--rust-sysroot` to
`shirudo bpm build` as for `shirudo build`. The package members are
`upatches/guard.upatch` and `upatches/guard.unload.upatch` by default.

Install `shirudo-rust-bpf-<version>` for the pinned Rust BPF sysroot.

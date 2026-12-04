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

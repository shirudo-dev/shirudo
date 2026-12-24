---
name: upatch-rust
description: Writes and builds Rust BPF upatches. Use with the upatch skill when working on a Rust upatch.
paths:
  - upatches/**/*.bpf.rs
  - vendor/bpf-rs/**
---

# Rust upatches

Follow the upatch skill for attach kinds, fmod_ret rules, target kernels,
cost, build and sign, Beefile, publish and load. This skill covers what
differs for Rust. The experimental bpf-progs API rules are in
[vendor/bpf-rs/bpf-progs/API.md](../../../vendor/bpf-rs/bpf-progs/API.md).

Write a `#![no_std]` Rust crate root ending in `.bpf.rs`. Run
`shirudo build <name>.bpf.rs`. The helper uses the pinned rustup
toolchain unless it was built with `SHIRUDO_RUSTC_PATH`. Use
`--rust-sysroot <dir>` to override the sysroot. Use
`--experimental-rust-core` to build with `bpf-build`; the same option applies to Rust Beefile members. For other Cargo dependencies,
compile and link the object first and pass the `.bpf.o` to the command.

The two `cve-2026-31431-af-alg-block` sources under
`upatches/kernel-cve/` show the hook entry and license section in each
language. Emit `Dual BSD/GPL` in the object's `license` section.

Use `bpf_progs::` for the BPF program crate. Declare partial kernel
structs with `kernel_types!` and use `Kptr` for every kernel field read
so the reads receive CO-RE relocations. The upatch skill's advice to
write a C accessor for CO-RE does not apply when using bpf-progs: the
driver generates the accessor. `Kptr` field access corresponds to C's
`BPF_CORE_READ`.

Use `fentry!`, `fexit!`, `tp_btf!` and `lsm!` for the corresponding C
`SEC` and `BPF_PROG` declarations. Decode kernel pointer arguments as
`Option<Kptr<T>>`. The LSM macros take named hook arguments and a required
previous `Result`; propagate it with `prev?`. `lsm_void!` names a void
hook and has no previous result. Use `lsm_sleepable!` for a sleepable
`lsm.s/` hook, one that may call a sleeping kfunc such as
`bpf_get_file_xattr`. Declare the license with `license!`, which emits
the C license section.

`uprobe_x86!` attaches to an x86-64 userspace function by path and
symbol or file offset. Its `X86Context` reads the first six System V
arguments and can set the return register or advance the instruction
pointer. A register change requires the exact target ABI and instruction.
Use `UserAddr` for addresses in the probed task: `read::<T>()` copies a
`Pod` value with `bpf_probe_read_user` and returns `None` on a fault.

`maps!` supports array, per-CPU array, per-CPU hash, task storage and socket storage
maps: `TaskStorage<T>` and `SkStorage<T, F>`, with extra creation flags
`F`, take the `int` key and `BPF_F_NO_PREALLOC` that local storage
needs. `PerCpuHash<K, V, N>` uses `Pod` keys and values; `get_ptr`
returns map memory, `set` accepts update flags, and `atomic_fetch_add!`
updates a `u64` field through a valid map-memory pointer in an unsafe
block. Use `kfunc!` for kfunc declarations.
An array map's `get_ptr` gives a raw pointer for helpers and in-place
access. Other runs can write the value, so do not make a Rust reference
to shared map memory. `AtomicTaskStorage<T>` exposes typed atomic field
operations under an `RcuGuard` without copying the whole value. Use
`task_atomic_field!` to name an aligned `u32` or `u64` field.

A shield invokes `bpf_progs::shield!()` once and returns
`shield_block(Errno::EPERM)`, or another error, on each path that
refuses, as a C shield includes `shield.h`. It declares the
`shirudo_shield` map that `upatch list` reads; do not declare a map of
that name yourself. `shield_block` uses `fetch_add`, so it needs the C
shim of `--experimental-rust-core`.

Use `arena_map!(static name: pages, address)` for an mmapable arena.
The unsafe `allocate` method takes a page count and byte bound; the bound
must fit the target's allocated pages. `Arena` checks bounds and alignment
for 32-bit and 64-bit reads, writes and atomic operations without making
references to arena memory. An allocation must outlive each handle; to
reconstruct one from a stored address, use unsafe `Arena::from_raw` and
call the map's `bind` method in programs that did not allocate it.

Use `bpf_loop!(count, &mut context, callback, ContextType)` with a named
callback returning `LoopControl`. For task and VMA iterators, declare
`task_iterator_support!`, pin a `TaskIter` or `VmaIter` before its unsafe
`start`, and hold an `RcuGuard` when the kernel requires RCU. The iterator
calls its destroy kfunc on drop. `next` returns a raw kernel pointer whose
validity follows the iterator and RCU rules. `kernel_typedefs!` names C
typedefs declared in `kernel_types!` so the shim uses their C spelling.

The [crate reference](../../../vendor/bpf-rs/bpf-progs/README.md) lists
the supported forms and their safety rules. The
[interim contract](../../../Documentation/internals/rust-bpf-contract.rst) describes the probe records and C shim.

The `try_` field names need a nightly macro feature; use `try_get` with
the field constant on stable Rust. Generic map structs produce invalid
BTF names, so `maps!` emits a separate struct for each map. Rust's
`AtomicU64::fetch_add` is unavailable for BPF; the driver links the C
helper used by an array's `fetch_add`.

`testing/fixtures/rust-core/example/` exercises bpf-progs, generated
kernel types, maps, kfuncs and CO-RE.

`shirudo build` selects BPF v4 and disables jump tables for Rust, so
the whole v4 instruction set is there.

For a standalone Rust crate, set `source = "guard.bpf.rs"` in an
`[[upatches]]` table. Pass `--rust-sysroot` to
`shirudo bpm build` as for `shirudo build`. The package members are
`upatches/guard.upatch` and `upatches/guard.unload.upatch` by default.

Install `shirudo-rust-bpf-<version>` for the pinned Rust BPF sysroot.

# bpf-progs API rules

The entire crate is experimental. Names and interfaces can change as the
compiler, verifier and shirudo's Rust build path develop. These rules
cover the in-tree crate and the app-sandbox additions under development;
the latter are identified below and are not yet in this checkout.

## Safety

A safe API must uphold Rust's validity, lifetime and aliasing requirements
for every input its signature accepts. The BPF verifier checks the loaded
program's pointer provenance, bounds and permitted operations; it can
reject a safe Rust program and does not replace the API's Rust safety
contract. Mark an operation `unsafe` when the caller must establish a
pointer's provenance, lifetime, type or other invariant. State each
obligation in its safety documentation.

For example, `helpers::ktime_get_ns()` takes no pointer and is safe;
`unsafe { Kptr::from_raw(ptr) }` requires a non-null kernel pointer valid for the chosen hook lifetime. A safe wrapper must not let
an invalid value reach an unchecked operation, even when the verifier
would normally refuse the resulting BPF.

## Names and forms

Follow the kernel and libbpf names for helpers, kfuncs, map types and
program types, omitting the `bpf_` prefix in safe helper wrappers and
using Rust casing for types. Keep an actual kfunc's kernel symbol intact.
Use Rust conventions for operations that express Rust concepts, such as
`try_get` returning `Option`. For example, `get_current_pid_tgid` wraps
`bpf_get_current_pid_tgid`, `Array` corresponds to `BPF_MAP_TYPE_ARRAY`,
and `kfunc!` declares `bpf_strlen` under its kernel name.

Use a macro when a declaration must emit a section, a symbol, a record or
an implementation tied to the declared name. Use a function for an
operation on values, with an unsafe boundary where needed. Use Rust
attributes for compiler metadata on declarations, not as a substitute
for a callable function. For example, `maps!` emits a `.maps` symbol,
`ktime_get_ns()` reads a clock, and `#[repr(C)]` fixes a shared layout.

## Pointers and CO-RE

Keep kernel and user addresses distinct and do not turn either into a
Rust reference without proving its validity and access rules. Use `Kptr`
for a BTF-typed kernel object during the hook invocation, and declare
only the fields used with `kernel_types!`. Read those fields through the
generated CO-RE accessor; do not assume offsets. For example,
`file.try_get(file::f_flags)` returns `None` if the field is absent.
`Option<Kptr<T>>` represents a nullable typed pointer. Use the appropriate
kernel helper to copy user memory rather than dereferencing a user address.
`UserAddr` holds an address in the current task; `read::<T>()` copies a
`Pod` value and returns `None` when the helper reports a fault. Each
read observes user memory separately. `uprobe_x86!` exposes an x86-64
register context with System V argument reads and return-register and
instruction-pointer writes. Those writes require knowledge of the target
binary and its calling convention.

The app-sandbox additions introduce `Embed<T>` for a struct embedded in
a kernel object and `Addr` for a kernel address and `UserAddr` for a user address. For example,
`file.f_path()` yields a `Kptr` to an embedded `path`; an `Addr` field reads as a `KernelAddr`, not a Rust reference. Both
address types offer bounded probe and string reads. The additions also
allow raw pointers and `Kptr<T>` arguments in `kfunc!` and a `()` return
for a C `void` return. Calling a kfunc remains unsafe and must meet its
verifier and lifetime rules.

## Maps

Name map types after their kernel counterparts and make the key and value
requirements explicit. `maps!` currently declares `Array<T, N>` and
`PerCpuArray<T, N>` with `u32` keys and `Pod` values. `Pod` requires a
copyable, pointer-free value valid for every bit pattern, without padding
or cross-field invariants and with a defined shared layout. Implementing
it is unsafe. `#[derive(bpf_progs::Pod)]` checks the field types and
rejects padding on a non-generic `#[repr(C)]` struct with named fields. For example, `maps! { static seen: Array<u64, 4>; }`
provides `seen.get(0) -> Option<u64>` and
`seen.set(0, &value) -> Result<(), Errno>`. Lookup returns a copy, not a
reference to concurrently writable map memory; `fetch_add` returns the
previous value in an `Option`.

The app-sandbox additions add `TaskStorage` and `SkStorage`, with
`BPF_F_NO_PREALLOC` and optional extra flags. For example,
`unsafe { state.get(owner) }` returns a copy or `None`; its owner must
be the BTF pointer for the map's object type. `get_ptr` is unsafe and
returns map memory for a helper that requires it; callers must observe
its lifetime and concurrent access rules. `PerCpuHash<K, V, N>` accepts
`Pod` keys and values and returns a raw pointer to the current CPU
value; `set` accepts kernel update flags. `atomic_fetch_add!` requires a
valid pointer to a writable `u64` in map memory.

## Results and errors

Use `Option` for absence and `Result<T, Errno>` for an operation that can
fail with a kernel errno. Preserve raw return conventions at raw helper
and kfunc boundaries; convert only where the wrapper can state the
meaning. For example, a map lookup returns `None` on a miss, an update
returns `Err(errno)` on failure, and an LSM body returns `Ok(())` to
allow or `Err(EPERM)` to deny. The app-sandbox `lsm_sleepable!` uses the
same result convention as `lsm!`. Both macros map named parameters to
hook slots through the selected kernel's generated table and require a
previous `Result` parameter. A void hook uses `lsm_void!` without a
previous result. Unknown hooks or parameter names fail compilation.

## Scope and additions

Put general BPF facilities in the crate; keep policy, application names,
configured limits and workload-specific state in the upatch. For example,
a generic `Array` belongs in the crate, whereas an AF_ALG denial policy
belongs in its upatch.

When adding a helper or kfunc, follow its kernel prototype and verifier
requirements, choose a safe wrapper only if it can uphold its contract,
and test success and refusal. When adding a map or program type, define
its section and BTF shape, key and value bounds, and supported return
values, then test the emitted object and a load on a target kernel. For
example, a sleepable LSM macro must emit `lsm.s/<hook>` and be tested on a
sleepable hook and a refused hook. Update the shim and probe records when
the addition needs generated C or BTF, the shim contract in
`Documentation/internals/rust-bpf-contract.rst` when its format changes,
the crate reference and tests, and `.agents/skills/upatch-rust/SKILL.md`
when author guidance changes. The app-sandbox shim removes temporary
accessor symbols from the final object; tests must check both generated
records and the final object's symbols and relocations.

Task storage also accepts `helpers::current_task()` with `get_current`
and `delete_current`. The token selects the task at each operation and
contains no kernel pointer.

`#[derive(bpf_progs::ReadOnly)]` provides volatile scalar getters for a
`#[repr(C)]` config. Integer array getters are bounds checked and return
`Option<T>`; arrays of `ReadOnly` structs return `Option<&T>`. The caller
keeps the config static in `.rodata` for libbpf to populate before load.

`AtomicTaskStorage<T>` returns an RCU-bound handle with typed atomic field
operations. It provides no whole-value copy. The field descriptor names an
aligned `u32` or `u64` field; other programs sharing the map must use
compatible atomic access to that field.

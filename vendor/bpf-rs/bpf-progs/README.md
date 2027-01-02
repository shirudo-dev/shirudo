# bpf-progs

`bpf-progs` supplies `no_std` APIs for Rust BPF programs. Import it as
`bpf_progs`; `prelude` exports the common types and macros. The source
modules document each API and its safety requirements. [API.md](API.md)
sets the rules for adding and naming interfaces.

## Hooks and license

`fentry!`, `fexit!` and `tp_btf!` define typed tracing hooks. `lsm!`
defines a non-sleepable LSM hook returning `Result<(), Errno>`: `Ok(())`
allows the operation and `Err(errno)` returns a negative errno. The
macro supports hooks whose return is 0 or a negative errno, not void or
boolean hooks. `lsm_sleepable!` is the same for a sleepable `lsm.s/`
hook, which may call sleeping kfuncs such as `bpf_get_file_xattr`.
`lsm!` and `lsm_sleepable!` take only the named hook arguments the body
uses and exactly one previous result of type `Result`. Propagate it with
`prev?` before the policy checks. `lsm_void!` defines a void-returning
hook, with no previous result and no body return value. Argument names and
positions come from the hook table generated with `vmlinux.h`; an unknown
hook or argument fails compilation.

The header-only build uses the checked-in fallback table generated from the
staged `7.4-shirudo-ci-20261123` kernel BTF. Run
`tools/gen-vmlinux-h/refresh-lsm-hooks.sh <btf>` to refresh that table and
`vendor/linux/vmlinux.h` from the same BTF. Header-only builds using a
different kernel must refresh the fallback first. A normal BTF-based build
writes its table to `build/vmlinux-lsm-hooks.txt`, not the source tree.

`uprobe_x86!` defines an x86-64 uprobe at a file offset or symbol. Its
`X86Context` reads the first six System V arguments and can write the
return register and advance the instruction pointer. Those writes require
knowing the target binary and its calling convention. `UserAddr` holds a
user address separately from a kernel pointer, and `read` copies a `Pod`
value through `bpf_probe_read_user`, returning `None` on a fault.
`license!` emits the license section. The prelude exports the errno
constants alongside `Errno` and `Result`.

`#[derive(bpf_progs::Pod)]` checks that every field of a non-generic
`#[repr(C)]` struct with named fields is `Pod` and that the struct has no
padding. The struct must also implement `Copy`. The standalone build driver
compiles the derive for the host before compiling the BPF program.

`#[derive(bpf_progs::ReadOnly)]` generates volatile scalar getters for a
non-generic `#[repr(C)]` config struct. An integer array getter accepts an
index and returns `Option<T>`; an array of `ReadOnly` structs returns an
`Option<&T>` so its fields can be read through their getters. Scalar fields
must implement `Pod`. The caller still declares the static and its `.rodata`
section, allowing libbpf to set the initial bytes before load.

`AtomicTaskStorage<T>` exposes only typed atomic field operations, not a
whole-value copy. Use `task_atomic_field!(T, field: u32)` or `u64` to name
an aligned field. A lookup takes a `Kptr<task_struct>` and an `RcuGuard`;
the returned handle cannot outlive the guard. Declare
`task_iterator_support!()` for the guard. All programs sharing the map must
use compatible atomics for each field.

## Kernel fields and kfuncs

`kernel_types!` declares partial kernel structs and field constants.
`Kptr<T>` holds a kernel pointer for the hook invocation; field access
uses generated CO-RE accessors. `try_get` returns `None` when a field is
absent or a pointer field is null. Hook arguments use
`Option<Kptr<T>>`. `Kptr::from_raw` is unsafe: the caller must ensure the
pointer is non-null and valid for the hook lifetime. A field declared
`Embed<T>` is a struct held inside the object and reads as a `Kptr<T>`
to it; a field declared `Addr` reads as a `KernelAddr`, and a field
declared `UserAddr` reads as a user-space address. Both offer bounded
probe reads and bounded string reads. `helpers::ktime_get_boot_ns()`
returns boot time including suspend. `kfunc!` declares kfuncs, with integer, C string and
kernel struct pointer arguments including `Kptr<T>`, and `()` returns;
the driver generates the shim needed
to retain their BTF references.

For names that are C typedefs instead of struct tags, declare their fields
with `kernel_types!` and name them in `kernel_typedefs!`; the generated
accessors use the typedef spelling for the type and embedded members.

## Maps, helpers and atomics

`maps!` declares `Array<T, N>` and `PerCpuArray<T, N>` maps with `u32`
keys. Values implement `Pod`; `get` and `set` copy values and array maps
also support `fetch_add` for `u64`. `get_ptr` returns a raw pointer to an
array value for helpers and in-place operations; other runs can change it.
`Pod` is an unsafe trait: its values
must be valid as bytes copied through a map. `TaskStorage<T>` and
`SkStorage<T, F>` declare local storage maps with an `int` key and
`BPF_F_NO_PREALLOC` plus the flags `F`; `get` copies an owner's value
and the unsafe `get_ptr` returns a pointer to it, optionally created,
for helpers that take map memory. Raw helpers are unsafe and callers
must satisfy their kernel contracts. The `helpers` module also exposes
selected safe wrappers and `printk!`. `PerCpuHash<K, V, N>` uses `Pod`
keys and values; `get_ptr` returns map memory for the current CPU, and
`set` takes the kernel update flags. `atomic_fetch_add!` adds to a `u64`
field through a valid map-memory pointer inside an unsafe block.

`shared_atomic_support!()` enables unsafe `atomic::cmpxchg_u32` and
`atomic::load_acquire_u32` on aligned shared map memory. Concurrent
accesses to the same integer must use compatible atomic operations.

`bpf_loop!(count, &mut context, callback, ContextType)` calls a named
function with the iteration index and mutable context. The callback
returns `LoopControl::Continue` or `LoopControl::Break`. The macro
returns the helper's iteration count or negative error.

`arena_map!(static obs_arena: 40, 0x100000000)` declares an mmapable
arena with 40 pages and the given mapping address. Its unsafe `allocate`
method returns a bounded `arena::Arena` handle; its byte length must fit
the pages allocated on the target kernel. A program that reads an arena
allocated by another program calls the map's `bind` method first. The
handle offers aligned 32-bit and 64-bit reads, writes, acquire loads,
release stores, compare-and-exchange and fetch-and-add. It never gives
out references to arena memory. The allocation must remain live while a
handle is used, and reconstructing a handle from a stored address is unsafe.

`task_iterator_support!()` enables `iter::TaskIter`, `iter::VmaIter` and
`iter::RcuGuard`. Pin an iterator before calling its unsafe `start`;
dropping it calls the matching destroy kfunc even when initialization
failed. `next` returns a raw kernel pointer, valid only under the kernel's
iterator and RCU rules. The verifier checks the program type and RCU
context.

`fetch_add` uses a C helper because Rust's `AtomicU64::fetch_add` is not
available on the BPF target. The build driver selects the C shim. The
macro emits a distinct map struct for each map to avoid generic BTF
names. Use `try_get` with a field constant on stable Rust; generated
`try_` method names require a nightly macro feature.

`helpers::current_task()` selects the current task. Task storage maps
provide `get_current(task, flags)` and `delete_current(task)` without a
raw task pointer. Each operation looks up the task when it runs.

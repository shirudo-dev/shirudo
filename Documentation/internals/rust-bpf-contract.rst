..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: shirudo contributors

Interim Rust BPF build contract
===============================

This proposed version 1 contract connects the Rust BPF macros to the
host shim builder. The BPF program crate is ``bpf-progs``, imported as
``bpf_progs``. It is an interim interface, not an author-facing API.
The probe and clean compilations use the same source and target. Each
compiles a Rust static library with fat LTO; the driver extracts its
post-LTO bitcode. The BPF sysroot's ``core`` must contain bitcode.
Use the pinned stable Rust toolchain from ``make -s rust-version`` with
a matching BPF sysroot built for v4. The ``bpf-btf`` tool can generate
selected declarations from a BTF file; the source supplies the selected
types and fields, for example through ``BPF_KERNEL_TYPES``.

Probe records
-------------

With ``--cfg bpf_core_probe``, the macros emit retained byte records in
ELF sections named ``.bpf.core``. The host reads every section with that
name in section order. Each item below is UTF-8 followed by a NUL byte;
records are concatenated without padding. Identifiers use ASCII
C identifier syntax. The host rejects malformed, conflicting or unknown
records instead of generating partial output.

* Field: ``BPF_CORE_FIELD_V1``, struct name, field name, field type.
  The type is one of ``u8``, ``u16``, ``u32``, ``u64``, ``i8``,
  ``i16``, ``i32``, ``i64``, ``ptr_`` followed by a struct name,
  ``embed_`` followed by the struct name of a member held inside the
  object, or ``addr`` for any other pointer member.
* Kfunc: ``BPF_CORE_KFUNC_V1``, function name, return type, zero or more
  argument types, then an empty item. Types use Rust spelling: ``i32``,
  ``u32``, ``i64``, ``u64`` and ``*const u8``. The latter represents a
  C ``const char *`` for the interim ``bpf_strlen`` declaration. An
  argument may also be ``*const`` or ``*mut`` followed by a path, which
  represents a pointer to the C struct named by the path's last segment,
  ``struct bpf_dynptr *`` for ``*mut bpf_progs::kfunc::bpf_dynptr``.
  ``Kptr<file>`` represents ``const struct file *``. A return type of
  ``()`` represents C ``void``; arguments cannot have this type.
* Atomic: ``BPF_CORE_ATOMIC_V1``, operation name. The supported operation
  is ``fetch_add_u64``.
* Shared atomic: ``BPF_CORE_SHARED_ATOMIC_V1``. The shim supplies acquire
  loads, release stores and compare-and-exchange operations for 32-bit and
  64-bit task-storage fields.

Named LSM hook arguments use a table generated from the same BTF as
``vmlinux.h``. The build places it at ``build/vmlinux-lsm-hooks.txt`` and
the operator package installs it beside the header. A caller supplying
only ``BPF_VMLINUX_H`` uses the checked-in fallback table generated from
``7.4-shirudo-ci-20261123``; the header and fallback must describe the
same kernel. ``tools/gen-vmlinux-h/refresh-lsm-hooks.sh <btf>`` refreshes
both the fallback and the generated header from one BTF file. The Rust
build driver passes the selected table to the host procedural macro.
Unknown hook or argument names fail compilation. The table fixes context
slot positions at build time; a changed hook prototype on the target
requires a build against the matching header and table.

The clean pass omits ``bpf_core_probe`` and emits no probe section.
Both passes set ``--cfg bpf_core_shim`` to select the Clang backend.
The two backend selections must not be enabled at once; a future native
backend will use ``bpf_core_native`` instead.
Both passes also set ``--cfg bpf_c_shim`` when the C shim supplies
kfunc declarations or atomic functions. A future native field backend
can keep using those facilities.
The crate itself can be compiled without either backend cfg; records and
backend checks are emitted where its macros expand in the program.

An optional read is written ``file.try_get(file::f_flags)``. The crate
and program do not require nightly language features. Map declarations
emit a non-generic struct for each map: generic Rust type names are not
valid kernel BTF map names.

Shim
----

For each field of ``struct T``, the shim defines
``__bpf_read_T_FIELD`` and ``__bpf_exists_T_FIELD``. The first performs
the field read and the second returns the CO-RE field-existence query as
an integer. Pointer reads preserve the kernel pointer type. The host
rejects distinct field pairs that map to the same symbol. The shim uses
the kernel C declarations supplied to Clang, including flattened
anonymous members, to generate relocations.

For an ``embed_`` field, ``__bpf_read_T_FIELD`` returns the member's
address and the shim checks the member's struct type. For an ``addr``
field it returns the pointer as an unsigned 64-bit integer and the shim
checks that the member is a pointer.

For each kfunc, the shim emits an ``extern`` declaration with
``__ksym`` and a used static function that calls it. The shim bitcode
comes before the clean Rust bitcode in the LLVM link; optimization and
BPF code generation follow the link. This order preserves the kfunc BTF
metadata needed by libbpf.
The kernel header may also declare that function weak, leaving a weak
undefined symbol for libbpf to resolve. Optional kfunc existence checks
are not part of this contract.

When requested by an atomic record, the shim also defines
``__bpf_atomic_fetch_add_u64`` using ``__sync_fetch_and_add``. Programs
without an atomic record do not receive that function.

..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: upatch authors

Go upatches
===========

A upatch can be written in a subset of Go. ``shirudo build
--experimental-go`` compiles a ``<name>.bpf.go`` file with TinyGo, fits
the result to BPF and signs the object as it signs an object built from
C.
:doc:`/reference/cli/build` gives the option and the pinned TinyGo
release, and :doc:`/internals/go-bpf-contract` the steps of the
compile. The support is experimental: the names and forms below can
change.

The program imports shirudo's Go library, package ``bpf`` of module
``github.com/shirudo-dev/shirudo/bpf/go``, in :src:`bpf/go/`. Its C
half, :src:`bpf/go/shim/shim.c`, holds the object's license, ``Dual
BSD/GPL``, and a function for each helper call, atomic operation and
arena access of the library. The build inlines those functions into the
program and leaves no copy of them in the object. The package comment in
:src:`bpf/go/doc.go` sums up this page.

Source file
-----------

- One file, ``<name>.bpf.go``, of package ``main``.
- It imports ``unsafe`` and ``github.com/shirudo-dev/shirudo/bpf/go``.
  The build takes that module from ``bpf/go`` of the shirudo checkout
  that holds the source or, failing that, of the checkout that holds the
  current directory, where it also takes the C headers. Outside a
  checkout it takes ``shirudo/bpf/go`` under the data directory
  ``shirudo-build`` was installed with. It downloads no module.
- It ends with ``func main() {}``, which the build drops. Its body is
  empty, or reads the settings that no program reads, as
  :ref:`go-decoders` shows.
- Its package variables have constant initial values, and it has no
  ``init()``: a BPF object has no code that runs before its programs.
- It declares no license.

This program, :src:`testing/fixtures/go/file-open-deny.bpf.go`, refuses
``open()`` to the tasks whose real user ID its setting ``deny_uid``
holds, and to no task while the setting is 0:

.. literalinclude:: ../../../testing/fixtures/go/file-open-deny.bpf.go
   :language: go
   :start-at: package main

Programs
--------

A program is a function of package ``main``. Two directives in its
comment and its signature describe it:

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Form
     - Meaning
   * - ``//go:section <section>``
     - The section, which decides where the program attaches, as
       :doc:`/upatches/write/attach-kinds` lists.
   * - ``//export <name>``
     - The program's name in the object, a C identifier, so that
       ``shirudo_serialize__<map>`` and ``shirudo_test__<id>`` can be
       written. TinyGo drops a function that has a section and no
       ``//export``, without a message.
   * - ``func f(ctx unsafe.Pointer) int32``
     - The signature. A hook whose kernel function returns ``long``
       returns ``int64``.

The kernel passes a ``tp_btf``, ``fentry``, ``fexit``, ``fmod_ret`` or
``lsm`` program an array of 64-bit slots, one for each argument of the
function or hook. ``fexit`` adds the return value after the last
argument, ``fmod_ret`` and ``lsm`` the result so far.
``bpf.Arg(ctx, n)`` returns slot ``n`` as a ``uint64``, which the
program narrows to the argument's type, and ``bpf.ArgPointer(ctx, n)``
returns it as an ``unsafe.Pointer`` for an argument that points to
kernel memory. ``n``
is a constant, because the verifier refuses a context read at an offset
it does not know. A serializer converts its context to
``*bpf.SerializeCtx``.

A ``kprobe`` or ``uprobe`` program converts its context to
``*bpf.PtRegsX86``, the registers of x86-64. The first six arguments of
the function are in ``Di``, ``Si``, ``Dx``, ``Cx``, ``R8`` and ``R9``.
The library has no registers of another architecture. With the
``vmlinux.h`` of an arm64 or riscv64 kernel the type is undefined and the
build fails, as the build of a C program that uses ``PT_REGS_PARM1()``
for x86-64 does.

Kernel structs
--------------

A program reads a field of a kernel struct through a function without a
body, whose ``//export`` name spells the field:

.. code-block:: go

   //export core_read.sock.__sk_common.skc_family
   func sockFamily(sk unsafe.Pointer) uint16

The name is ``core_read.`` or ``core_load.``, the struct and the field,
with a ``.`` before each nested member. The build writes the C function
for it, and clang emits the CO-RE relocation that finds the field on the
target's kernel.

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Prefix
     - Access
   * - ``core_read.``
     - ``bpf_core_read()``, which takes any kernel address. The result
       is 0 when the read fails.
   * - ``core_load.``
     - A load through the pointer. The verifier takes it only for a
       pointer it knows the type of: an argument of a ``tp_btf``,
       ``fentry``, ``fexit``, ``fmod_ret`` or ``lsm`` program, the result
       of ``bpf.GetCurrentTaskBtf``, or a pointer loaded from one of
       these. A pointer read this way can be passed to a kernel function
       or to ``bpf.SkStorageGet``, one read with ``core_read.`` cannot.

The function takes one ``unsafe.Pointer`` and returns an
``unsafe.Pointer`` or an integer. The build fails when the size of the
result is not the size of the field, and when ``vmlinux.h`` has no such
struct or field. A bit field and an array have no accessor.

Maps
----

A map is a package variable in section ``.maps`` whose struct type
describes the map as libbpf's ``__uint`` and ``__type`` macros do:

.. code-block:: go

   type countMap struct {
   	type_       *[bpf.MapTypeArray]int32
   	max_entries *[1]int32
   	key         *uint32
   	value       *uint64
   }

   //go:section .maps
   //go:linkname counts counts
   var counts countMap

.. list-table::
   :header-rows: 1
   :widths: 22 30 48

   * - Field
     - Type
     - Value
   * - ``type_``
     - ``*[<type>]int32``
     - The map type, one of the ``bpf.MapType`` constants. Go cannot
       name a field ``type``, and the build renames this one.
   * - ``max_entries``
     - ``*[<entries>]int32``
     - The number of entries, of pages for an arena.
   * - ``map_flags``
     - ``*[<flags>]int32``
     - The creation flags, ``bpf.FNoPrealloc``, ``bpf.FMmapable`` and
       the others.
   * - ``map_extra``
     - ``*[<value>]byte``
     - The extra value, ``bpf.ArenaMapExtra`` for an arena.
   * - ``key``
     - ``*<type>``
     - The key type.
   * - ``value``
     - ``*<type>``
     - The value type.
   * - ``values``
     - ``[0]*<struct>``
     - For a map of maps, the struct that describes the inner map. It is
       the last field.

The array's length is the value. The kernel refuses BTF that describes
an array larger than 4 GiB minus 1 byte, so a field with ``int32``
elements takes a value of at most 1,073,741,823. ``bpf.ArenaMapExtra``
is larger, which is why the ``map_extra`` array has bytes for elements.
It takes a value of at most 4,294,967,295.

``//go:linkname <variable> <name>`` gives the map its name in the
object. Without it the name is ``main.<variable>``, and shirudo does not
pin a map with a dot in its name. ``bpf.MapLookupElem``,
``bpf.MapUpdateElem`` and ``bpf.MapDeleteElem`` take the map as
``unsafe.Pointer(&counts)``.

TinyGo drops a map that no program uses, without a message.

Settings
--------

A setting is a package variable in section ``.rodata`` with a plain
name, as ``deny_uid`` above. Read it through ``runtime/volatile``:
``volatile.LoadUint32(&denyUID)``. The compiler replaces a plain read
by the value the source gives, and the program then never reads a value
written into the object. A program cannot write a setting, and the
build refuses an assignment to one. TinyGo drops a setting that neither
a program nor ``main()`` reads, without a message.

A config upatch is written in C: ``shirudo build`` refuses
``--config-base`` with a ``.bpf.go`` input. A Go upatch can be the base
of one. :src:`upatches/app-sandbox/app-sandbox.bpf.go` declares the
outer map that :src:`upatches/app-sandbox/policy/app-sandbox-policy.bpf.c`
fills.

``bpm build --experimental-go`` compiles a ``.bpf.go`` source that a
Beefile names. A ``[[upatches.rodata]]`` entry sets a setting by its
linkname, as :doc:`/reference/formats/beefile` describes, and ``bpm
build`` writes the generated value into the object before it signs the
upatch:

.. code-block:: toml

   [[upatches]]
   source = "file-open-deny.bpf.go"

   [[upatches.rodata]]
   symbol = "deny_uid"
   input = "uid.txt"
   generator = ["python3", "gen_uid.py"]
   update = ["python3", "gen_uid.py"]

.. _go-decoders:

Decoders
--------

``bpf.LuaDecoder(<upatch>, <map>, <source>, <signal>)`` returns the
manifest that binds a Lua decoder to a map, as ``SHIRUDO_LUA_DECODER``
does in C (:doc:`/upatches/write/decoders`). The signal is
``bpf.DecoderExportLog`` or ``bpf.DecoderExportMetric``:

.. literalinclude:: ../../../upatches/kernel-obs/userns-unshare-counter.bpf.go
   :language: go
   :start-at: //go:section .rodata
   :end-before: type

No program reads the manifest, so ``main()`` reads one of its fields
with ``runtime/volatile``, which keeps the variable in the object:

.. literalinclude:: ../../../upatches/kernel-obs/userns-unshare-counter.bpf.go
   :language: go
   :start-at: func main()

Library
-------

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Function
     - Does
   * - ``KtimeGetNs()``, ``KtimeGetBootNs()``
     - ``bpf_ktime_get_ns()``, ``bpf_ktime_get_boot_ns()``
   * - ``GetCurrentPidTgid()``, ``GetCurrentUidGid()``,
       ``GetSmpProcessorID()``
     - ``bpf_get_current_pid_tgid()``, ``bpf_get_current_uid_gid()``,
       ``bpf_get_smp_processor_id()``
   * - ``GetCurrentComm(*[TaskCommLen]byte)``
     - ``bpf_get_current_comm()``
   * - ``ProbeReadKernel(dst, size, src)``,
       ``ProbeReadKernelStr(dst, size, src)``
     - ``bpf_probe_read_kernel()``, ``bpf_probe_read_kernel_str()``,
       from a kernel address, an ``unsafe.Pointer``
   * - ``ProbeReadUser(dst, size, src)``,
       ``ProbeReadUserStr(dst, size, src)``
     - ``bpf_probe_read_user()``, ``bpf_probe_read_user_str()``, from an
       address in the current task, a ``uintptr``
   * - ``MapLookupElem(m, key)``, ``MapUpdateElem(m, key, value, flags)``,
       ``MapDeleteElem(m, key)``
     - ``bpf_map_lookup_elem()``, ``bpf_map_update_elem()`` with
       ``bpf.Any``, ``bpf.NoExist`` or ``bpf.Exist``,
       ``bpf_map_delete_elem()``
   * - ``GetCurrentTaskBtf()``
     - ``bpf_get_current_task_btf()``
   * - ``TaskStorageGet(m, task, flags)``,
       ``TaskStorageDelete(m, task)``, ``SkStorageGet(m, sk, flags)``
     - ``bpf_task_storage_get()``, which creates a missing value with
       ``bpf.StorageGetFCreate``, ``bpf_task_storage_delete()``,
       ``bpf_sk_storage_get()``
   * - ``ActivePolicy(task)``
     - The policy bits of a task, from the map ``shirudo_task_policy``.
       A upatch that calls it also declares ``shirudo_sock_policy``,
       because ``bpm build`` requires both maps of a upatch with policy
       labels.
   * - ``GetFileXattr(file, name, buf, size)``
     - ``bpf_get_file_xattr()``, in a sleepable program. ``name`` ends in
       a NUL, as ``bpf.XattrPolicy`` does, and ``buf`` points into a map
       value.
   * - ``RcuReadLock()``, ``RcuReadUnlock()``
     - ``bpf_rcu_read_lock()``, ``bpf_rcu_read_unlock()``
   * - ``IterNum``, ``IterTask``, ``IterTaskVMA``
     - The open-coded iterators ``bpf_iter_num``, ``bpf_iter_task`` and
       ``bpf_iter_task_vma``, with the methods ``New``, ``Next`` and
       ``Destroy``. Call ``Destroy`` on every path after ``New``, also
       when ``New`` fails.
   * - ``CompareAndSwapUint32(p, old, v)``
     - An atomic compare-and-exchange that returns the value before it
   * - ``FetchAddUint64(p, delta)``, ``FetchAddUint32(p, delta)``
     - An atomic add that returns the value before it
   * - ``LoadAcquireUint64(p)``, ``LoadAcquireUint32(p)``
     - A load-acquire
   * - ``StoreReleaseUint64(p, v)``, ``StoreReleaseUint32(p, v)``
     - A store-release
   * - ``ArenaAllocPages(m, pages)``
     - ``bpf_arena_alloc_pages()`` on the arena map ``m``, which returns
       the address of the first page or 0
   * - ``NewArena(m, addr, size)``
     - An ``Arena``, the ``size`` bytes at ``addr`` of the arena map
       ``m``

The helpers return what their kernel functions return, an error as a
negative errno. ``bpf.EPERM`` and the other errno constants are
positive.

``MapLookupElem`` returns nil when the map has no element for the key.
The build does not see a missing nil test of its result, because TinyGo
adds no check for a pointer that comes from an ``unsafe.Pointer``. The
verifier refuses the program at load.

Use the atomic operations of ``bpf``, not ``sync/atomic``. llc stops on
a ``sync/atomic`` load or store with "sequentially consistent (seq_cst)
atomic load/store is not supported". ``atomic.AddUint64`` returns the
value after the add, where ``bpf.FetchAddUint64`` returns the value
before it.

Arenas
------

A Go upatch keeps records in an arena as a C upatch does, for the
reasons :doc:`/upatches/write/maps-arenas-serializers` gives. Go has no
pointer into an arena, so a program holds an arena address as a
``uintptr`` and reaches the memory through an ``Arena``, whose methods
take an offset into its range:

- ``LoadUint64``, ``LoadUint32``, ``StoreUint64`` and ``StoreUint32``
  read or write once, as ``READ_ONCE()`` and ``WRITE_ONCE()`` do.
- ``LoadAcquireUint64``, ``LoadAcquireUint32``, ``StoreReleaseUint64``
  and ``StoreReleaseUint32`` read with acquire and write with release
  ordering, for a record a program publishes in the arena.
- ``CompareAndSwapUint64`` writes a value if the arena holds the value
  the caller expects, and returns the value before.
- ``SwapUint64`` writes a value and returns the previous value in one
  atomic exchange. Every load and store the program does before the
  exchange takes effect before every load and store it does after.
- ``FetchAddUint64`` and ``FetchAddUint32`` add atomically and return
  the value before.

Each returns ``false`` and leaves the arena untouched when the bytes at
the offset are not all in the range, when their address is not a
multiple of the access size, or when the ``Arena`` has the address 0,
which ``ArenaAllocPages`` returns when it fails. Each
also makes the program refer to the arena map, because the verifier
refuses an arena access in a program that does not: "addr_space_cast
insn can only be used in a program that has an associated arena".

The arena map takes ``bpf.ArenaMapExtra`` as its ``map_extra``, an
address below 4 GiB. The kernel allocates pages of an arena only once
the arena has an address, from ``map_extra`` or from the first process
that maps it, and no process maps a upatch's arena. The kernel also
refuses an arena whose range crosses a multiple of 4 GiB, so with this
address an arena holds at most 3 GiB.

The test-run program ``shirudo_test__<id>``, which shirudo runs once at
load, allocates the pages with ``bpf.ArenaAllocPages`` and publishes
the address in a package variable with ``bpf.StoreReleaseUint64``. A
hook reads it with ``bpf.LoadAcquireUint64``, returns while it is 0,
and builds its ``Arena`` with ``bpf.NewArena``.

:src:`testing/fixtures/go/arena-records.bpf.go` keeps records that
way, in two tables it switches between as
:src:`upatches/kernel-obs/obs_table.h` does:

- A hook appends to the active table. It publishes a record by storing
  the timestamp last, with ``StoreReleaseUint64``.
- The serializer ``shirudo_serialize__recs`` reads each timestamp with
  ``LoadAcquireUint64`` and shows a record without one as zeros.
- Unless the read peeks, the serializer first points the hooks at the
  other table. It then renders the table they left, empties it with
  ``SwapUint64`` and counts each record without a timestamp as lost.
- A hook that read the old table's address before the switch can still
  write into that table. The serializer counts each index taken there
  that it did not render as a lost record, as "Switching buffers" in
  :doc:`/upatches/write/memory-consistency/hazards` says.

A serializer writes into the ``shirudo_ser`` map, whose values are
``bpf.SerialChunk``: the layout of ``struct serial_chunk`` in
:src:`bpf/lib/serializer.h`, with ``bpf.SerializeCtx`` for its context
and ``bpf.SerialMagic`` and the other ``Serial`` constants. The library
fails to compile when a size differs from the one ``serializer.h``
checks.

Go subset
---------

These build and pass the verifier:

- Structs, fixed-size arrays and slices of them, constants and generics.
- Loops with a bound the verifier can see.
- ``unsafe.Pointer`` for the context, map values and helper arguments.
- ``runtime/volatile`` for settings.
- A direct call of a Go function that the optimizer leaves out of
  line. Such calls with six arguments, with a struct of four fields as
  the argument and with two or three results load on the 7.4 kernel.

These stop the build:

- A heap allocation, which includes a local variable whose address is
  taken and that is larger than 256 bytes.
- A bounds, nil or division check that the optimizer cannot remove.
  Test the index, pointer or divisor before the access.
- 128-bit arithmetic, which LLVM can make of a loop that sums a product.
- What needs the Go runtime or a library function: goroutines,
  channels, ``defer``, Go maps, an ``append`` whose result the compiler
  cannot size, string concatenation and floating point.
- ``sync/atomic`` loads and stores.
- A package variable whose initial value TinyGo cannot compute at build
  time, an ``init()`` function or code in ``main()``, when it calls the
  library or uses a variable that a program uses. Go would run it when
  the program starts, and a BPF object has no such code. A volatile read
  of a setting is allowed, because it only keeps the setting.
- An assignment to a setting.
- A program, map or setting whose name holds a character other than an
  ASCII letter, a digit, ``_`` or ``.``.

For a heap allocation, a kept check and 128-bit arithmetic, the message
names the function and the cause. Go maps, string concatenation and an
``append`` the compiler cannot size show up as heap allocations. TinyGo
names the line of a goroutine. The other messages come from llc and do
not name the cause: "invalid register/token name" under a line of
riscv64 assembly for a channel or a ``defer``, and "A call to built-in
function '<name>' is not supported" for floating point.

Related
-------

- :doc:`/upatches/write/attach-kinds` for the sections
- :doc:`/upatches/write/maps-arenas-serializers` for arenas and the
  serializer protocol
- :doc:`/reference/cli/build` for ``--experimental-go``
- :doc:`/internals/go-bpf-contract` for what the build does to the
  program

..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: All readers

LuaJIT and the decoder sandbox
==============================

A upatch that records observations leaves them in BPF maps as binary
records only its author knows how to read. shirudo turns those bytes into
OpenTelemetry records with a small Lua program, the decoder, that the
author ships and signs together with the BPF programs. This page explains
why decoders are Lua, what LuaJIT is, how shirudo runs a decoder and what
it restricts, and where those restrictions stop.

Why decoders exist
------------------

A serializer walks an arena structure in kernel context and writes
fixed-size records into 4096-byte pages. The pages are correct and
complete, but they are bytes: a timestamp in boot-time nanoseconds at
offset 16, a command name of up to 16 bytes at offset 96, a counter per
CPU. A collector cannot do anything with them until someone applies the
record layout.

The obvious places to put that knowledge do not work. Built into shirudo,
every new record layout would need a new shirudo release, while upatches
are written and shipped on their own schedule. Rendered generically from
BTF, a flat map of counters comes out readable, but a record in an arena
page has no BTF type the reader can find, and the meaning of its fields,
which timestamp to convert and which counters to sum, is the author's. A
native plug-in, a shared object loaded into shirudo, would be arbitrary
machine code running in a process that holds runtime authority.

What remains is a small program in a memory-safe language, written by the
upatch author, delivered inside the signed artifact and run by an
interpreter that shirudo embeds and restricts. shirudo uses Lua for it.

Lua and LuaJIT
--------------

Lua is a small scripting language designed to be embedded in a host
program. The host creates an interpreter state through a C API, decides
which libraries the state can see, loads code into it and calls functions
in it. Lua code has no access to files, processes or the network except
through library functions the host makes available.

LuaJIT is an implementation of Lua 5.1, with its C API and ABI, and a
few extensions from Lua 5.2. It pairs an interpreter written in assembler
with a trace compiler that turns frequently run code into machine code,
and adds an FFI library through which Lua code can call C functions and
touch raw memory. shirudo links LuaJIT as one of its fixed libraries and
uses only its interpreter.

Three statements in the LuaJIT documentation shape how shirudo uses it.
LuaJIT does not verify the bytecode it loads, so crafted bytecode can
crash the interpreter. Compiled traces ignore the debug hooks that an
embedder uses to interrupt running code. And the documentation
recommends sandboxing untrusted Lua code at the process level rather
than inside the interpreter.

How a decoder reaches the target
--------------------------------

The BPF source declares each decoder in ``.rodata`` with a
``struct decoder_manifest`` from
:src:`bpf/lib/decoder.h`. The manifest starts with the magic
``DECD`` and names the language (``1``, Lua), the host API version, the
input format (``1``), the signal to export (``1`` for a log, ``2`` for a
metric), the map it decodes and, where it fits, the upatch's name, the
Lua source file relative to the BPF source, and the entry point.

``shirudo-build`` finds the manifests when it builds the artifact, reads
each source file and embeds the sources in the ``DCDB`` section of the
loader's data before it signs. The kernel's signature check of the
loader therefore covers the decoders, and a decoder cannot be added or
changed without the signing key. The format is in
:doc:`/reference/formats/upatch-format`.

On the target, ``shirudo upatch load`` keeps the artifact it loaded as
``/var/lib/shirudo/upatches/<name>.upatch``, sealed state that only
shirudo writes. At export, shirudo opens that archived copy as sealed
state, looks for the decoder of the map being exported and runs it.
There is no decoder search path and no directory to drop a script into.

Running a decoder
-----------------

shirudo creates a fresh interpreter state for every decoder run and
closes it afterwards, so nothing a decoder leaves behind reaches the next
run. The state allocates through a function that refuses to hold more
than 32 MiB in total. The limit covers everything the state allocates,
the input table included, and a decoder that reaches it fails with a
memory error.

The allocator function uses LuaJIT's allocator for addresses its garbage
collector can represent, including on arm64 where the libc heap can sit
above its 47-bit limit. A separate empty state owns the allocator arena
and releases it after the decoder state closes. Decoder allocations are
zeroed and scrubbed before release. The empty owner state and allocator
bookkeeping are outside the limit.

The state opens the standard libraries and then removes these globals:
``io``, ``os``, ``package``, ``require``, ``debug``, ``jit``, ``ffi``,
``dofile``, ``loadfile``, ``load``, ``loadstring``, ``module``,
``collectgarbage``, ``newproxy``, ``xpcall`` and ``print``, and the
pattern functions ``find``, ``match``, ``gmatch`` and ``gsub`` from
``string``. What remains is the language itself with ``string``,
``table``, ``math``, ``bit``, ``coroutine``, ``pcall`` and the other base
functions. LuaJIT runs finalizers with hooks off, and the handler
``xpcall`` calls for an error the hook raised runs while the hook is
still active, so either would run code the budget never counts:
``newproxy`` is the one way to a value with a finalizer that the state
leaves, and the metatable of the slot values shirudo hands the decoder
is locked.

shirudo turns off the JIT compiler for the state, so every instruction
runs in the interpreter where the instruction hook sees it. It loads the
decoder as source text only, in mode ``"t"``, so LuaJIT refuses a
bytecode chunk.

A count hook runs every 100 interpreter instructions and draws from a
budget of one million instructions. The budget covers both running the
chunk at the top of the source and the call to the entry point. When the
budget is spent, the hook raises the error ``decoder instruction limit
exceeded`` and from then on runs at every instruction, raising it again:
``pcall`` or ``coroutine.resume`` catch the error, but the next
instruction of their caller raises it anew, so the decoder unwinds to
shirudo.

The same hook runs at every call and bounds the C stack. A call from
one Lua function to another takes none, but a call that passes a C
function does: each comparison of ``table.sort`` that calls a function
of the decoder, and each coroutine that resumes another. LuaJIT bounds
only the Lua stack, and every coroutine has one of its own, so nested
coroutines that each recurse through such calls would run the process
out of stack. Once the calls of a decoder have taken 256 KiB of C stack,
the hook raises ``decoder calls nest too deep`` at the next call. That
is about 1,000 nested comparisons or 3,000 nested coroutines on x86-64,
far more than a decoder needs.

The entry point receives one table: the upatch and map names, the start
and current time as decimal nanosecond strings, the map's type and sizes,
and either its entries as hex strings or the serializer's pages. A global
table ``shirudo`` provides helpers that split pages into fixed-size
slots, read integers and strings from a slot at an offset, and do exact
64-bit arithmetic on decimal strings, since a Lua number cannot hold a
nanosecond timestamp. The accessors read only the copy of the data they
were given and return zero or an empty string for an offset out of range.

A log decoder returns a table, which becomes the body of the log record.
A metric decoder returns a list of OpenTelemetry metric objects. shirudo
serializes the result itself, refuses nesting deeper than 32 levels and
output larger than its size limits, and drops the snapshot with a
diagnostic on any error rather than export a partial record.
:doc:`/upatches/write/decoders` describes the input table, the helpers and the
return contract in full.

How shirudo uses it
-------------------

shirudo runs decoders in ``shirudo upatch map`` when it exports a map
over OTLP or as JSON, which is what the map export timer does with
``shirudo upatch map --all``. Reading shirudo's maps and
running a serializer require runtime authority, so the decoder runs
inside a process that holds it. ``--all`` decodes the maps one after the
other in that one process. :doc:`opentelemetry` explains what happens to
the records afterwards, and :doc:`/operate/run/telemetry` sets up the export.

Attach scripts
--------------

A upatch with an XDP or a tcx program, or with a ``uprobe`` or
``uretprobe`` program whose section names no binary, ships a second kind
of Lua program, the attach script, which says which devices the program
goes on or which files it goes into, and which entries the maps of the
upatch hold. Any other upatch may ship one for its maps. The BPF source declares it with a
``struct attach_manifest`` from
:src:`bpf/lib/attach.h`, the build embeds its sources in the ``ATSC``
section of the signed data, and shirudo runs it in a state made the same
way as a decoder's: the same globals removed, source text only, the
compiler off and 32 MiB of memory, in a process with runtime authority.
Three things differ.

- Its input is the node. A host function, ``shirudo.nl_dump()``, sends
  one netlink dump request and returns the kernel's answers, which root
  with ``CAP_NET_ADMIN`` shapes. A second one, ``shirudo.build_id()``,
  returns the GNU build ID of the file at a path, a file that root can
  replace. A decoder reads bytes that a signed
  program wrote. The settings of the script are signed: it reads the
  ``.rodata`` variables of its upatch as slots. The types by which
  shirudo encodes a key or a value that the plan gives as a table are
  signed as well, in the BTF of the upatch.
- Its budget grows with that input, by 1000 instructions for each
  answer on top of the million, so a rule that looks at every device
  does not fail on a node for having many.
- It has a deadline of 30 seconds, as the instruction budget does not
  count the time a dump takes. The hook reads the clock at every call
  and every 100 instructions, so the deadline ends a script between
  two calls of a library function and not inside one.

shirudo runs it in ``upatch load``, at boot restore, in ``upatch
reconcile``, in ``status`` and in ``upatch get``, and checks the plan it
returns before it acts on it. A script can name a second function, which
``upatch map --all`` runs the same way for the table it sends as a log
record.
:doc:`/upatches/write/attach-scripts` describes the input, the device
library, the plan and that record.

Limits
------

- Time spent inside a C function, such as ``string.rep``, the sorting
  of ``table.sort`` or one of the ``shirudo`` helpers, does not count
  against the budget. Each is bounded by the size of its arguments, which
  the memory limit bounds in turn.
- A decoder has no wall-clock deadline. The instruction budget and the
  memory limit are what bound it.
- The global list is a denylist. Every function of the standard library
  that the list does not name stays available.
- A decoder runs inside a process with runtime authority, not in a
  separate process. The LuaJIT interpreter is therefore part of the
  target's trusted computing base, and a flaw in it that a signed decoder
  can reach runs with shirudo's authority.
- At export, shirudo reads the decoder from the archived artifact again
  and compares its bytes with the payload digest on the pin directory,
  but does not verify its signature a second time: the kernel did at
  load, and the seal has protected the archive since.

These limits bound a mistake or misbehavior in a decoder that carries a
valid signature. A decoder without one never runs. The threat model
lists the residual risks in :doc:`/security/threat-model`.

Related
-------

- :doc:`/upatches/write/decoders` for writing a decoder
- :doc:`/upatches/write/attach-scripts` for writing an attach script
- :doc:`/upatches/write/maps-arenas-serializers` for the records a decoder
  reads
- :doc:`opentelemetry` for the records a decoder produces
- :doc:`/security/threat-model` for the residual risks

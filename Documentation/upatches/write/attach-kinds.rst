..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: upatch authors

Attach kinds
============

The section name of a program decides where it attaches. ``shirudo build``
reads it, refuses the sections below the table, and records the attach
kind and target in the signed attach metadata. After the signed loader
has created the programs, ``shirudo upatch load`` attaches each one, checks
the link against the metadata and pins it.

.. list-table::
   :header-rows: 1
   :widths: 27 18 33 22

   * - Section
     - Program type
     - Attached by
     - Target kernel needs
   * - ``fentry/<function>``, ``fentry.s/<function>``
     - tracing
     - ``BPF_RAW_TRACEPOINT_OPEN``
     - the base requirements
   * - ``fexit/<function>``, ``fexit.s/<function>``
     - tracing
     - ``BPF_RAW_TRACEPOINT_OPEN``
     - the base requirements
   * - ``fmod_ret/<function>``, ``fmod_ret.s/<function>``
     - tracing
     - ``BPF_LINK_CREATE``, ``BPF_MODIFY_RETURN``
     - ``CONFIG_FUNCTION_ERROR_INJECTION`` for functions marked for error
       injection, ``CONFIG_BPF_FMODRET_SCAN`` for functions the kernel
       build tags
   * - ``lsm/<hook>``, ``lsm.s/<hook>``
     - LSM
     - ``BPF_LINK_CREATE``, ``BPF_LSM_MAC``
     - the base requirements
   * - ``tp_btf/<tracepoint>``
     - tracing
     - ``BPF_RAW_TRACEPOINT_OPEN``
     - the base requirements
   * - ``kprobe/<symbol>``, ``kprobe/<symbol>+<offset>``
     - kprobe
     - ``perf_event_open`` on the kprobe PMU, ``BPF_LINK_CREATE``,
       ``BPF_PERF_EVENT``
     - ``CONFIG_KPROBES``, ``CONFIG_KPROBE_EVENTS``
   * - ``kretprobe/<symbol>``
     - kprobe
     - as ``kprobe``, with the return-probe bit set
     - ``CONFIG_KPROBES``, ``CONFIG_KPROBE_EVENTS``
   * - ``kprobe.multi/<symbol>[,<symbol>...]``
     - kprobe
     - ``BPF_LINK_CREATE``, ``BPF_TRACE_KPROBE_MULTI``
     - ``CONFIG_FPROBE``
   * - ``kretprobe.multi/<symbol>[,<symbol>...]``
     - kprobe
     - as ``kprobe.multi``, with ``BPF_F_KPROBE_MULTI_RETURN``
     - ``CONFIG_FPROBE``
   * - ``uprobe/<path>:<function>[+<offset>]``, ``uprobe/<path>:0x<offset>``,
       their ``uprobe.s`` forms
     - kprobe
     - ``perf_event_open`` on the uprobe PMU, ``BPF_LINK_CREATE``,
       ``BPF_PERF_EVENT``
     - ``CONFIG_UPROBE_EVENTS``
   * - ``uretprobe/<path>:<function>``, ``uretprobe/<path>:0x<offset>``,
       their ``uretprobe.s`` forms
     - kprobe
     - as ``uprobe``, with the return-probe bit set
     - ``CONFIG_UPROBE_EVENTS``
   * - ``uprobe``, ``uprobe.s``, ``uretprobe``, ``uretprobe.s``
     - kprobe
     - as ``uprobe`` and ``uretprobe``, with a cookie, at the offsets of
       the files the attach script names
     - ``CONFIG_UPROBE_EVENTS``
   * - ``uprobe.multi/<path>:<glob>``, ``uprobe.multi.s/<path>:<glob>``
     - kprobe
     - ``BPF_LINK_CREATE``, ``BPF_TRACE_UPROBE_MULTI``,
       ``BPF_F_UPROBE_MULTI_PATH_FD``
     - ``CONFIG_UPROBE_EVENTS``
   * - ``uretprobe.multi/<path>:<glob>``,
       ``uretprobe.multi.s/<path>:<glob>``
     - kprobe
     - as ``uprobe.multi``, with ``BPF_F_UPROBE_MULTI_RETURN``
     - ``CONFIG_UPROBE_EVENTS``
   * - ``usdt/<path>:<provider>:<name>``,
       ``usdt.s/<path>:<provider>:<name>``
     - kprobe
     - as ``uprobe.multi``, with a cookie and a semaphore offset per site
     - ``CONFIG_UPROBE_EVENTS``
   * - ``cgroup_skb/ingress``, ``cgroup_skb/egress``
     - cgroup skb
     - ``BPF_LINK_CREATE`` on ``/sys/fs/cgroup``,
       ``BPF_CGROUP_INET_INGRESS`` or ``BPF_CGROUP_INET_EGRESS``
     - ``CONFIG_CGROUP_BPF``, cgroup v2 at ``/sys/fs/cgroup``
   * - ``netfilter``
     - netfilter
     - ``BPF_LINK_CREATE``, ``BPF_NETFILTER``, IPv6 pre-routing
     - ``CONFIG_NETFILTER``, ``CONFIG_NETFILTER_BPF_LINK``
   * - ``xdp.frags``
     - XDP
     - ``BPF_LINK_CREATE``, ``BPF_XDP``, native driver mode, on the
       devices the attach script names
     - native XDP and multi-buffer support on those devices
   * - ``tcx/ingress``, ``tcx/egress``
     - classifier
     - ``BPF_LINK_CREATE``, ``BPF_TCX_INGRESS`` or ``BPF_TCX_EGRESS``, at
       its place in the chain of each device the attach script names
     - the base requirements
   * - ``syscall``, named ``shirudo_serialize__<map>``
     - syscall
     - not attached, run by ``shirudo upatch map``
     - the base requirements
   * - ``syscall``, named ``shirudo_test__<id>``
     - syscall
     - not attached, run once at load
     - the base requirements

The base requirements are the kernel options shirudo itself needs, listed
in :doc:`/operate/plan/system-requirements`. They include BPF trampolines, BTF
and the BPF LSM, which is why the BTF-based kinds need nothing more.

Every attached program becomes one link pinned at
``/run/shirudo/bpffs/upatches/<name>/link`` when the upatch has one attach
program, and at ``link_0``, ``link_1`` and so on, in the order of the
object, when it has several. ``<name>`` has every ``.`` written as ``~d``.
A upatch with an XDP or a tcx program always uses ``link_0``, ``link_1``
and so on, because one program can attach to several interfaces. So
does a upatch with a uprobe or uretprobe program that names no binary,
whose links into files have pins of their own, see
`uprobe and uretprobe by plan`_.

fentry and fexit
----------------

``fentry`` runs at the entry of a kernel function with its arguments,
``fexit`` at its return with the arguments and the return value. Write
the program with ``BPF_PROG()`` and the function's parameters. The
verifier checks the prototype against the kernel's BTF.

The signed loader looks the function up in the target's BTF and loads the
program with that BTF id as its attach target. shirudo then calls
``BPF_RAW_TRACEPOINT_OPEN`` with no name, so the kernel attaches at the
BTF id the program carries. A function that is not in the target's BTF,
often because the compiler inlined it, fails inside the loader, as
``verifier_rejected`` in phase ``payload_load``, and never reaches the
attach step.

``fentry.s`` and ``fexit.s`` declare sleepable programs. The kernel admits
them only on functions it allows to sleep in: system call entry points
and, with ``CONFIG_FUNCTION_ERROR_INJECTION``, the functions marked for
error injection that may sleep.

fmod_ret
--------

``fmod_ret`` runs at the entry of a function. A non-zero return skips the
function body, and the caller receives that value. This is the kind for a
shield that refuses a call before the vulnerable code runs.

shirudo attaches with ``BPF_LINK_CREATE`` and attach type
``BPF_MODIFY_RETURN``, without a fallback. The kernel admits ``fmod_ret``
on two sets of functions:

- Declared targets: ``security_*`` hooks, system call entry points and
  functions marked for error injection or return modification. The
  error-injection marks take effect only with
  ``CONFIG_FUNCTION_ERROR_INJECTION``. The kernel does not check the
  value the program returns.
- Functions the kernel build tagged with the errors they return, on an
  x86-64 or arm64 kernel built with ``CONFIG_BPF_FMODRET_SCAN``. The
  program returns 0 or an error of the function's list, each as a
  constant. For a function that returns ``long``, declare the program
  ``long BPF_PROG(...)``. A program that returns anything else fails to
  load.

On any other function the load fails in phase ``payload_load``.
``fmod_ret.s`` declares the sleepable variant, which the kernel admits
on the functions that take ``fentry.s``, and not on a function that is
a target by its tag alone.

The tag is a ``DECL_TAG`` in the kernel's BTF that points at the
function. Print the function's id, then the tag with that id. ``<btf>``
is the BTF of the target's kernel, ``/sys/kernel/btf/vmlinux`` on the
target or a copy of that file. The ids and the list differ from kernel
to kernel. These are the test VM's:

.. code-block:: console

   $ bpftool btf dump file <btf> format raw | \
       grep -F "FUNC 'vfs_fallocate'"
   [97236] FUNC 'vfs_fallocate' type_id=41205 linkage=static
   $ bpftool btf dump file <btf> format raw | \
       grep 'bpf_fmodret_retval:.* type_id=97236 '
   [57548] DECL_TAG 'bpf_fmodret_retval:-95,-29,-27,-22,-21,-19,-9,-1' type_id=97236 component_idx=-1

A function without such a line is not tagged, and a ``vmlinux.h`` does
not show the tags. :doc:`/concepts/background/fmod-ret` explains how the
build finds the functions and their errors, and what a skipped call can
break.

The kernel skips a run of an ``fmod_ret`` program that is already running
on the CPU, and the call then goes through. :doc:`pitfalls` says when, and
why an ``lsm`` program is the place to refuse an operation where a hook
covers it.

lsm
---

``lsm/<hook>`` attaches a program to the LSM hook ``security_<hook>``
calls, for example ``lsm/file_open`` or ``lsm/socket_connect``. The
program receives the hook's arguments and the return value of the BPF LSM
programs that ran before it on the same hook. A non-zero return on a hook
that returns ``int`` refuses the operation. ``lsm.s/<hook>`` declares a
sleepable program, which the kernel admits only on hooks it lists as
sleepable.

shirudo attaches with ``BPF_LINK_CREATE`` and ``BPF_LSM_MAC``. Every
target that runs shirudo has the BPF LSM active, because shirudo's own
enforcement programs are LSM programs.

tp_btf
------

``tp_btf/<tracepoint>`` attaches to a kernel tracepoint, for example
``tp_btf/sched_process_exec``, and receives the tracepoint's raw
arguments with their BTF types. Tracepoints are stable observation points
that the kernel maintains on purpose.

The loader resolves the tracepoint by BTF, and shirudo attaches with
``BPF_RAW_TRACEPOINT_OPEN`` as for ``fentry``.

kprobe and kretprobe
--------------------

``kprobe/<symbol>`` and ``kretprobe/<symbol>`` attach at the entry or the
return of any kernel function that kallsyms lists, whether or not it is in
BTF. ``kprobe/<symbol>+<offset>`` probes an instruction inside the
function. The offset is decimal or ``0x`` hexadecimal. A leading zero is
refused rather than read as octal, and a ``kretprobe`` takes no offset.
The program reads its arguments from ``struct pt_regs``, so the source
defines the ``__TARGET_ARCH_*`` macro for ``bpf_tracing.h``.

shirudo reads the kprobe PMU's type from
``/sys/bus/event_source/devices/kprobe/type`` and, for a return probe, the
return-probe bit from ``.../kprobe/format/retprobe``, opens a perf event
for the symbol and offset, and attaches the program to it with
``BPF_LINK_CREATE`` and ``BPF_PERF_EVENT``.

A kprobe may call ``bpf_override_return()`` to refuse a call. The kernel
allows that only at the entry of a function on its error-injection list
and with ``CONFIG_BPF_KPROBE_OVERRIDE``. Elsewhere the kernel refuses
the link, and the load fails in phase ``link_create``.

kprobe.multi and kretprobe.multi
---------------------------------

``kprobe.multi/<symbol>[,<symbol>...]`` and
``kretprobe.multi/<symbol>[,<symbol>...]`` attach one program to the
entry or return of each named kernel function. The builder records the
distinct symbol names in sorted order in signed attach metadata. Globs
and empty list elements are unsupported. The target creates a
``BPF_TRACE_KPROBE_MULTI`` link; return probes set
``BPF_F_KPROBE_MULTI_RETURN``. Programs receive ``struct pt_regs`` as
regular kprobes do.

uprobe and uretprobe
--------------------

``uprobe/<path>:<function>`` and ``uretprobe/<path>:<function>`` attach to
the entry or the return of one function in a userspace binary, in every
process, for example ``SEC("uprobe//usr/bin/example:fooFunc")``.
``<path>`` is absolute. ``uprobe/<path>:<function>+<offset>`` probes an
instruction inside the function; the offset is decimal or ``0x``
hexadecimal, a leading zero is refused rather than read as octal, and a
``uretprobe`` takes none. ``<path>:0x<offset>`` in place of a function
probes that file offset in the binary, for code no symbol names. The
program reads its arguments and, in a ``uretprobe``, the return value from
``struct pt_regs``, as a ``kprobe`` does.

A ``uprobe`` program may also write the registers of the task in
``struct pt_regs``: the general-purpose registers, the stack pointer and
the instruction pointer. When it changed the instruction pointer, the
kernel continues the task there and does not run the probed instruction.
The ``tls-pqc-kex`` package (:doc:`/upatches/learn/examples`) returns
from a function that way, with a result of its own. The kernel refuses
a ``kprobe`` program that writes a register.

The builder resolves the function as libbpf does, refusing a name that
matches no symbol or several at different addresses, adds the offset and
records the one file offset it gets with the binary's GNU build ID in the
signed metadata, as for ``uprobe.multi``. It refuses an offset that lies
outside the file, and one beyond 4 GiB, because the kernel reports a
uprobe link's offset in 32 bits.

On the target, shirudo opens and checks the binary as for
``uprobe.multi``, then reads the uprobe PMU's type from
``/sys/bus/event_source/devices/uprobe/type`` and, for a return probe, the
return-probe bit from ``.../uprobe/format/retprobe``, and opens a perf
event on every CPU for ``self/fd/<n>``, the descriptor it checked, at the
recorded offset. shirudo has the kernel resolve that path from a procfs
of its own that is mounted nowhere, so it leads to the inode shirudo
checked, whatever ``<path>`` names later and whatever a mount namespace
has over ``/proc``. shirudo attaches the program to the event with
``BPF_LINK_CREATE`` and ``BPF_PERF_EVENT``.

The kernel reports the descriptor path as the file of the link, so the
load records ``<path>`` on the pin directory. ``status`` and ``upatch
get`` show a upatch whose first program is such a probe at
``uprobe/<path>+0x<offset>`` or ``uretprobe/<path>+0x<offset>``, with
the file offset in hexadecimal.

``uprobe.s`` and ``uretprobe.s`` declare sleepable programs, as the
``.s`` forms of ``uprobe.multi`` do, with the same attach kinds, 10 and 11.

uprobe.multi and uretprobe.multi
--------------------------------

``uprobe.multi/<path>:<glob>`` and ``uretprobe.multi/<path>:<glob>``
attach to the entry or the return of every function in a userspace binary
whose symbol matches the glob, in every process, for example
``SEC("uprobe.multi//usr/bin/example:*Func")``. ``<path>`` is absolute.
The glob has libbpf's syntax: ``*`` matches any sequence and ``?`` one
character. A return program reads the return value with
``PT_REGS_RC()``; by then the registers no longer hold the arguments.

These kinds are resolved on the operator host. The builder opens the binary
at ``<path>``, matches the glob against its function symbols, converts the
matches to sorted file offsets and records them with the binary's GNU
build ID in the signed metadata. It refuses a glob that matches nothing
and a binary without a build ID. With ``--sysroot`` or ``--uprobe-file``,
it reads a copy of the target's binary in place of the one at ``<path>``
on the operator host (:doc:`/reference/cli/build`), and still records
``<path>``.

On the target, shirudo opens ``<path>``, requires a regular file that is
not on overlayfs, opens it again by its descriptor's entry in a procfs
of its own, which no mount covers, and compares device and inode, checks
that every offset lies inside the file, and compares the build ID. A
different binary fails with ``binary_mismatch`` in phase
``target_verify``, before any BPF is loaded, and the journal names both
builds:

.. code-block:: text

   upatch: uprobe target <path> has build ID <hex>, the upatch was built for <hex>
   upatch: uprobe target verification failed (binary_mismatch): Stale file handle

A file of an overlayfs fails with ``attach_target_overlay`` in the same
phase. The kernel puts a probe into the file of the layer that holds the
overlay file's data, and the first write to the overlay file copies it
up: what runs from ``<path>`` afterwards has no probe, while device,
inode and build ID read as before. Name the file in the directory of its
layer instead.

shirudo keeps that descriptor open and attaches with
``BPF_LINK_CREATE``, ``BPF_TRACE_UPROBE_MULTI`` and
``BPF_F_UPROBE_MULTI_PATH_FD``, and ``BPF_F_UPROBE_MULTI_RETURN`` for
``uretprobe.multi``, so the probes land in the inode it checked, not in
whatever the path names later. There is no path fallback.

A binary that a package upgrade or a reinstall replaces after the load
is another inode, without the probes: what starts from the path runs
unprobed while the upatch stays loaded. ``status`` names the file under
``BinariesCovered`` and gives the verdict ``degraded`` until the upatch
is loaded again; :doc:`/operate/run/read-status` gives each reason.

Boot restore runs in the initrd and opens ``<path>`` in the root file
system below ``/sysroot``, with the same checks. When the binary is
gone, lies on a file system the initrd does not mount, or has another
build ID than at the load, as after a package upgrade, the restore
leaves the upatch out and removes its archive: the target boots without
it, ``status`` lists it under ``BinariesCovered`` until the next boot,
and it stays unloaded until someone loads it again. Unload a upatch
before you upgrade a binary it probes, and load one built for the new
binary afterwards. A upatch for a binary on a file system the initrd
does not mount does not survive a reboot: keep such a binary on the
root file system. A tree sync does not load the upatch again, since it
applies an operation once.

``uprobe.multi.s`` and ``uretprobe.multi.s`` declare sleepable programs,
which may call ``bpf_copy_from_user()`` and fault in the user memory they
read. They take the same attach kinds, 7 and 9: ``BPF_F_SLEEPABLE`` is a
load flag the signed loader sets, so the signature covers it, and the
target attaches them as it does the others.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Limit
     - Value
   * - path
     - absolute, shorter than 4096 bytes
   * - build ID
     - 1 to 64 bytes
   * - offsets per program
     - 1 to 1,048,576
   * - glob
     - one pattern, without ``,`` or ``|`` alternation

usdt
----

``usdt/<path>:<provider>:<name>`` attaches to every site of a statically
defined tracepoint (USDT) in a userspace binary, in every process, for
example ``SEC("usdt//usr/bin/example:example:request")``. ``<path>`` is
absolute. The program is written with libbpf's ``usdt.bpf.h``: it
declares its arguments with ``BPF_USDT()`` or reads them with
``bpf_usdt_arg()``, and defines the ``__TARGET_ARCH_*`` macro for
``bpf_tracing.h``, as a kprobe does.

.. code-block:: c

   #define __TARGET_ARCH_x86
   #include "vmlinux.h"
   #include <bpf/bpf_helpers.h>
   #include <bpf/usdt.bpf.h>

   SEC("usdt//usr/bin/example:example:request")
   int BPF_USDT(on_request, int id, long size)
   {
           return 0;
   }

The builder reads the binary's ``.note.stapsdt`` notes on the operator
host. For each site of ``<provider>:<name>`` it records the file offset of
the probe, the file offset of the semaphore if the probe has one, and the
argument spec, where each argument is a constant, a register, or memory at
a register plus an offset, and on x86-64 also at a base register plus a
scaled index register. It reads the argument strings of x86-64, arm64 and
riscv64 binaries, records the binary's machine and GNU build ID, and
refuses a probe that is not there, a binary without a build ID, a binary
of another machine, an argument form it cannot read and two usdt programs
of one upatch on binaries of different machines.

Every usdt program of a upatch shares libbpf's ``__bpf_usdt_specs`` map.
The builder gives each distinct spec of the upatch an id, refuses more
specs than the map holds, which ``BPF_USDT_MAX_SPEC_CNT`` sets before
``usdt.bpf.h`` is included, and creates the map and
``__bpf_usdt_ip_to_spec_id`` with ``BPF_F_RDONLY_PROG``, as no program
writes them.

On the target, shirudo checks the binary as it does for
``uprobe.multi``, every semaphore offset included, and refuses a upatch
built for binaries of another machine than its own with
``binary_mismatch``. After the loader has run, it writes each spec into
``__bpf_usdt_specs`` with its registers at their offsets in this kernel's
``struct pt_regs``, and freezes the map. It then attaches with
``BPF_TRACE_UPROBE_MULTI`` through the checked descriptor, with each
site's spec id as the BPF cookie that ``usdt.bpf.h`` reads, and each
site's semaphore offset, so that the kernel counts the semaphore up while
the link exists and the application runs the code behind its probe.

``usdt.s`` declares a sleepable program and takes the same attach kind,
14.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Limit
     - Value
   * - path
     - absolute, shorter than 4096 bytes
   * - ``<provider>:<name>``
     - both present, no other ``:``, shorter than 128 bytes together
   * - build ID
     - 1 to 64 bytes
   * - sites per program
     - 1 to 1,048,576
   * - arguments per site
     - 12
   * - distinct specs per upatch
     - 4096, and no more than ``__bpf_usdt_specs`` holds

uprobe and uretprobe by plan
----------------------------

``uprobe``, ``uprobe.s``, ``uretprobe`` and ``uretprobe.s`` alone are
the sections of a program whose binary the source does not name. The
attach script of the upatch returns a plan, and the target puts the
program into the files the plan names for it, each at one offset of one
build, at load, at boot restore and at each ``upatch reconcile`` pass.
A section that names its binary is resolved against one file, and
another build of that file fails the load with ``binary_mismatch``. A
program by plan fits a library that nodes have in several builds, and
stays attached across an upgrade of it.
:doc:`/upatches/write/attach-scripts` says how to write the links.

``shirudo build`` records attach kind 17 for such a ``uprobe`` program
and 18 for a ``uretprobe`` program, with neither target nor offset, and
refuses a source that has one and no attach script. ``upatch load``
refuses an artifact without one as ``parser_rejected``. A upatch may
hold several such programs, beside programs of every other kind: the
plan names each link's program by its function name.

The program reads and writes ``struct pt_regs`` as a ``uprobe`` program
with a binary does. ``bpf_get_attach_cookie()`` returns the cookie of
the link a run came through, so what differs from build to build, such
as the offset of a member in a structure, travels in the cookie and one
program serves every build.

Links into files
~~~~~~~~~~~~~~~~

A link names a program, the absolute path of a file, the GNU build ID
the file must have, a file offset, a cookie and optionally the bytes
expected at the offset. For each path of the plan shirudo opens the
file as it does for ``uprobe.multi``, a regular file opened again by
its descriptor's entry in a procfs of its own with device and inode
compared, and reads its build ID. A link whose build ID the file has is
attached through that descriptor:

#. shirudo checks that the file is not on overlayfs, that the offset
   lies inside the file and, when the link names ``expect``, that the
   file holds those bytes there.
#. It opens a perf event on the uprobe PMU for the descriptor's entry
   in that procfs at the offset, so the probe goes into the inode it
   checked, whatever the path names by then and whatever root mounted
   over ``/proc``.
#. It attaches the program with ``BPF_LINK_CREATE`` and
   ``BPF_PERF_EVENT`` and the link's cookie.
#. It asks the kernel about the link, as the `Attach-scope check`_ says,
   and pins it.

A path that names no file, a path that names no regular file and a file
with another build ID hold no file of the link's build. ``on_refusal``
says what that means:

.. list-table::
   :header-rows: 1
   :widths: 16 84

   * - ``on_refusal``
     - A path without a file of the link's build
   * - ``"fail"``, the default
     - fails the load, which is undone, with ``attach_target_missing``
       for a path that names no file and ``binary_mismatch`` for
       another build. A boot restore warns and goes on without the
       link, and a reconcile pass leaves it.
   * - ``"skip"``
     - is left out, and the load, the boot restore or the pass goes on
       with the other links.

``on_refusal`` decides what a load, a boot restore and a pass do, not
what ``status`` reports. A path that names no file is not listed, as
nothing runs from it. A file of a build the plan has no link for, from
one of the programs it puts at the path or from any, runs without the
upatch: ``status`` lists it under ``BinariesCovered`` as ``a build its
plan does not cover`` and the node is ``degraded``, for ``"skip"`` and
``"fail"`` alike. A script that names a link for each build it knows,
as a table of builds does, has the node at ``ok`` while the file holds
the links of its own build.

Give a link ``"skip"`` when a node may lack the file. With ``"fail"``
the upatch does not load there, and ``bpm tree sync`` takes the failed
``add`` as applied and does not try it again, see `Missing attach
targets`_.

A boot restore runs in the initrd and reads each file of a plan in the
root file system below ``/sysroot``, so it attaches a link whose path
holds a file of its build there before the first process of the root
runs. It does not fail on a ``"fail"`` link whose path holds none: the
file can have changed since the load, and ``init`` does not fail for
that. ``shirudo-xdp-reconcile.timer`` runs a pass 5 seconds after boot
and then every 60 seconds, which attaches the link once a file of its
build is at the path. Until then a process that maps the file runs
without the program.

A file of the link's build can still refuse the link, in three ways:

.. list-table::
   :header-rows: 1
   :widths: 50 22 28

   * - Condition
     - Category
     - Reason in the journal
   * - The offset lies outside the file, or the file does not hold the
       bytes the link expects there
     - ``uprobe_site_mismatch``
     - ``the file does not hold what the link expects at its offset``
   * - The kernel takes no probe at the offset: ``perf_event_open``
       gives ``EINVAL``, ``ENOEXEC`` or the kernel's own error 524
     - ``uprobe_refused``
     - ``the kernel takes no probe at the offset``
   * - The file is on overlayfs, where the kernel puts the probe into
       the file of the layer that holds the data and the first write
       copies the file up, as for ``uprobe.multi``
     - ``attach_target_overlay``
     - ``the file is on overlayfs, where the first write takes it out of
       its probes``

``on_refusal`` decides on such a refusal as on a file that is not
there. A ``"fail"`` link fails the load, which is undone, and the
journal has ``uprobe: cannot attach <program> at offset 0x<offset> of
<file>: <reason>``. A ``"skip"`` link is left out, with the warning
``uprobe: skipping <program> at offset 0x<offset> of <file>: <reason>``. A
reconcile pass goes on past either link, writes no line for it, and
tries it again each time it runs. A boot restore, which reads the file
in the root file system, leaves either link out and goes on, with the
warning ``uprobe: <program> stays out of <file> at offset 0x<offset>,
and the next reconcile pass records the refusal: <reason>`` for a
``"fail"`` link: a restore that failed on a file would fail ``init`` at
every boot until the file changed.

Unlike a file that is not there, a refusal is recorded whatever
``on_refusal`` says. A load and a reconcile pass extend the measurement
register with a ``link_refused`` event and append its record to the
eventlog, which names the upatch, the program, the build ID of the
file, the offset and the failure category
(:doc:`/reference/eventlog`). It does not name the path. Each upatch,
program and category gives one record per boot, with the first file
that refused, and a boot restore writes none. ``attest verify`` lists
the record among the events after boot, so the operator sees which
build of a library a program is missing from.

``status`` lists the file under ``BinariesCovered`` as ``refuses a link
of its plan``, and the node is ``degraded``, for a ``"skip"`` link as
for a ``"fail"`` one: processes that map the file run without the
program. ``status`` attaches nothing. It reads the file system of the
file and the bytes at the offset itself, so an overlay and a mismatch
show at once. The kernel shows no reason for a
probe it does not take, so a file the kernel refuses a ``"skip"`` link
in reads ``a link of its plan is not attached`` until this boot's
eventlog holds a ``link_refused`` record with ``uprobe_refused`` for
the program.

Two more conditions stop a load, a boot restore of the upatch and a
reconcile pass, which exits 1, whatever ``on_refusal`` says:

.. list-table::
   :header-rows: 1
   :widths: 44 22 34

   * - Condition
     - Category
     - Journal
   * - The kernel has no uprobe PMU
     - ``kernel_abi_unsupported``
     - ``uprobe: cannot attach <program> at offset 0x<offset> of
       <file>: Operation not supported``
   * - The link the kernel reports is no uprobe link at the offset with
       the cookie
     - ``attach_scope_mismatch``
     - ``... Invalid cross-device link``

A file shirudo may not open or read fails a load with ``lsm_denied``,
whatever ``on_refusal`` says, and the journal has ``uprobe: <program>
cannot go into <file>: its file cannot be read``. A boot restore warns
and goes on without the link, a pass leaves it, and ``status`` counts
it as not attached.

The kernel checks the instruction at an offset only against the
processes that map the file when the probe is registered, and for a
file nobody maps it takes any offset. A probe that does not sit at the
start of an instruction then crashes the next process that runs the
code. ``expect`` is the check that works without a process.

Files that change
~~~~~~~~~~~~~~~~~

A probe sits in an inode, not at a path. shirudo holds a link for as
long as the plan names it, by program, path, build ID, offset and
cookie, and looks at the path again at each reconcile pass:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - At the path
     - The pass
   * - The file the link is in
     - does nothing.
   * - Another file of the same build, as after a package is installed
       again
     - attaches the link in that file as well and keeps the one in the
       file it replaced.
   * - A file of another build, or no file
     - keeps the link in the file it is in. The link of the plan that
       names the new build is attached in the new file; a new build no
       link names gets none.

A process that started before an upgrade maps the old file until it
exits, so the link in that file is what keeps the program in it. A plan
that names only the build a node has now drops the old link at the
upgrade, and the pass removes it: name every build the upatch knows.

A pass removes the pin of a link the plan no longer names, which takes
the probe out of that file. An unload removes them all. Until then a
link keeps the blocks of a replaced file allocated, also one that a
boot restore put into a file of the initrd.

Nothing tells shirudo that a file was replaced. A process that starts
on a new file before the next pass runs without the program for up to
60 seconds, and for good when the plan has no link for the new build.
A upatch that must not miss that window refuses the unknown file
itself, in an ``lsm`` program.

Paths are those of the mount namespace shirudo runs in. A process in a
container that brings its own copy of a library maps another file, and
no probe is in it. A file on overlayfs takes no link: name the file in
the directory of its layer, which is a file of the file system below.

Pins, location and status
~~~~~~~~~~~~~~~~~~~~~~~~~

The program is pinned as ``uprobe_prog_<i>`` in the pin directory of the
upatch, with ``<i>`` its index in the program table, so it stays loaded
while no file takes it. ``init`` and ``status`` require that pin and
count none of the link pins. A link is pinned as
``uprobe_link_<id>_<dev>_<ino>``: ``<id>`` is 32 hexadecimal digits of a
SHA-256 over the program's index, the offset, the cookie, the build ID
and the path, and ``<dev>`` and ``<ino>`` are the device and inode of
the file in hexadecimal. The kernel reports the offset and the cookie of
a uprobe link but not its file, so the name of the pin is what says
which link of the plan a pin holds and in which file. The pin directory
is in shirudo's sealed bpffs, where only shirudo makes and names pins.

The location ``status`` and ``upatch get`` report for a upatch whose
first planned program is one of these is ``uprobe (<n> links)``, or
``uprobe (waiting for a file)`` when it holds none. A upatch that has
links on devices too reports those.

``status`` runs the script and compares the plan with the pins, as for
device links. Under ``PlansApplied`` it gives two counts for a upatch:
the links of the plan that are not attached, which are the links a pass
would attach and the ``"fail"`` links without a file of their build,
and the pins that no link of the plan names. Either makes the node
``degraded`` until a pass has attached or removed them. A ``"skip"``
link without a file of its build is neither. ``upatch get`` lists every
link with its state under ``Uprobe links``
(:doc:`/reference/cli/upatch-get`).

cgroup_skb
----------

``cgroup_skb/ingress`` and ``cgroup_skb/egress`` see every IP packet that
a socket on the host receives or sends, as a ``struct __sk_buff``. The
program returns 1 to pass the packet and 0 to drop it.

shirudo opens ``/sys/fs/cgroup`` and attaches with ``BPF_LINK_CREATE``
and ``BPF_CGROUP_INET_INGRESS`` or ``BPF_CGROUP_INET_EGRESS``, so the link
sits on the root of the unified cgroup hierarchy. The kernel runs every
program attached there and drops a packet if one of them says so.

netfilter
---------

``netfilter`` attaches a program as a netfilter hook for IPv6 at
``NF_INET_PRE_ROUTING`` with priority ``NF_IP6_PRI_RAW_BEFORE_DEFRAG``
(-450). The program runs before connection tracking and before IPv6
defragmentation, so it sees fragments as they arrive. It receives a
``struct bpf_nf_ctx`` and returns ``NF_ACCEPT`` or ``NF_DROP``.

shirudo fixes the family, hook and priority. The section name carries
none of them. A shield that needs another family or hook is written as a
``cgroup_skb`` or ``lsm`` program.

XDP
---

``xdp.frags`` is the section of every XDP program. The section names no
device: the attach script of the upatch reads the devices of the node
and returns a plan, and the target attaches the program to the devices
the plan names for it, in the initial network namespace, at load, at
boot restore and at each ``upatch reconcile`` pass.
:doc:`/upatches/write/attach-scripts` says how to write the script.

Section and script
~~~~~~~~~~~~~~~~~~

An XDP program is ``SEC("xdp.frags")``, loaded with
``BPF_F_XDP_HAS_FRAGS``, so it can run on a device whose MTU does not
fit one buffer. ``shirudo build`` refuses single-buffer ``xdp``, and a
section with anything behind either name, such as ``xdp/2``,
``xdp/devmap`` or ``xdp.frags/cpumap``.

A upatch with an XDP program carries an attach script. The build refuses
a source without one, and ``upatch load`` refuses an artifact without
one as ``parser_rejected``. A upatch may hold several XDP programs: the
plan names each link's program by its function name.

The plan of the script is all that puts an XDP program on a device. Each
of its links names a program, the ifindex of a device and what a refusal
by the device means, ``on_refusal``:

.. list-table::
   :header-rows: 1
   :widths: 16 84

   * - ``on_refusal``
     - A device that refuses the program
   * - ``"fail"``, the default
     - fails the load, which is undone, and fails a boot restore. A
       reconcile pass leaves the device without the program and warns
       on every pass.
   * - ``"skip"``
     - is left without the program, and the load, the boot restore or
       the pass goes on with the other links.

A refusal is one of four answers of the device: it has no native XDP, it
does not report multi-buffer support, its driver refuses the program in
its current settings, or it runs another XDP program. `Outcomes`_ lists
them. Anything else that stops an attach fails it whatever ``on_refusal``
says.

A refusal is recorded whatever ``on_refusal`` says. A load and a
reconcile pass extend the measurement register with a ``link_refused``
event and append its record to the eventlog, which names the upatch, the
program, the device and the failure category
(:doc:`/reference/eventlog`). Each upatch, program and category gives
one record per boot, with the first device that refused, so a program
that many devices refuse for one reason has one record. ``attest
verify`` lists it among the events after boot.

``status`` follows ``on_refusal``. A device that refuses a ``"fail"``
link is a difference under ``PlansApplied``, and the node is
``degraded``. A device that refuses a ``"skip"`` link is the plan
applied: ``PlansApplied`` stays ``OK`` and names the link in its detail,
and the verdict is ``ok``. ``status`` attaches nothing, so it takes a
``"skip"`` link as refused only from what it can read: the device has no
native XDP, reports no multi-buffer support or runs another XDP program,
or this boot's eventlog holds a ``link_refused`` record with
``xdp_driver_refused`` for the program. A device that shows none of
these and lacks the link is a difference until a pass attaches it,
whatever its link says.

Devices two upatches name
~~~~~~~~~~~~~~~~~~~~~~~~~

A device runs one native XDP program at a time, so the kernel refuses
the second link on a device that two upatches name. Nothing compares the
plans beforehand: ``bpm tree append`` cannot run a script for the nodes
it publishes to, and ``upatch load`` does not run the scripts of the
upatches already loaded. The upatch that attaches second gets the
refusal ``xdp_device_occupied``: its load fails when its link says
``"fail"`` and goes on without the device when it says ``"skip"``, and
the eventlog records the refusal either way. When
the device appears after both loaded, the reconcile pass attaches the
upatch it reaches first, records the refusal for the other, and
``status`` lists the device for the other
under ``PlansApplied`` as ``another XDP program attached``.

Attachment
~~~~~~~~~~

shirudo attaches in the driver only, never replaces an XDP program a
device runs, and checks each link before it pins it. `Outcomes`_ gives
what each condition does; this section adds what the table cannot.

Links use ``XDP_FLAGS_DRV_MODE``. Generic XDP, which runs in the stack
after the socket buffer is built, is not supported, as it filters too
late to be of use, so a driver without native XDP is not covered. A
device that runs a generic or offloaded program, which shirudo never
attaches, holds its XDP slot: it is occupied like one running another
driver-mode program.

A device without native XDP refuses with ``EOPNOTSUPP`` and reports no
XDP features, as a bridge does. Any other refusal is the driver ruling
XDP out in its current settings, ``xdp_driver_refused``: ``EOPNOTSUPP``
from a device that reports native XDP, as ``virtio_net`` gives while the
host does GRO_HW or checksum offload and ``bnxt`` with header-data
split, ``EINVAL`` from ``mlx5`` with LRO or hardware GRO on, ``ENOSPC``
from a veth with fewer rx queues than its peer has tx queues, and
``ERANGE`` from a driver whose MTU is too large. The journal names the
driver's own errno.

An XDP program whose plan names no device still loads: a pin of its
own, ``xdp_prog_<i>``, keeps it. Boot restore attaches the same way:
it skips what a load skips and fails where a load fails, and ``init``
then stops with the register unbound. A device that a upatch restored
before this one holds fails the restore of a ``"fail"`` link like any
other refusal, also one that reconcile only warned about before the
reboot. A setting root makes after boot is the reconcile pass's to
meet, which leaves the device unattached, warns, and lets ``status``
list it.

A plan names a device by its ifindex, which names it for a moment: the
device can go, and another can take the number, between the script's
read and the attach. A device that is gone by then is passed over
whatever ``on_refusal`` says, as the next plan does not name it. The
ifindex the kernel reports for the new link is checked before the link
is pinned. The link reports no namespace, so the load checks its own
before the script reads the devices.

Multi-buffer drivers
~~~~~~~~~~~~~~~~~~~~

A device the plan names must report multi-buffer support,
``NETDEV_XDP_ACT_RX_SG``, beside native XDP. One that does not is the
refusal ``xdp_multibuf_unsupported``. A script that names only devices
that can take the program reads what each reports with
``netdev.xdp_features()`` and leaves the others out of its plan. In a
tree, a failed ``add`` stops ``bpm tree sync`` at that operation, so
scope a upatch whose links say ``"fail"`` with a node label.

These drivers report multi-buffer XDP in Linux bpf-next at 53435562a725:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Driver
     - Hardware or use
   * - ``veth``
     - Virtual Ethernet pairs
   * - ``virtio_net``
     - Virtio guest adapters, with mergeable receive buffers
   * - ``ice``, ``i40e``, ``idpf``
     - Intel
   * - ``mlx5``
     - NVIDIA ConnectX, with LRO and hardware GRO off
   * - ``bnxt``
     - Broadcom NetXtreme
   * - ``ionic``
     - AMD Pensando
   * - ``fbnic``
     - Meta
   * - ``atlantic``
     - Marvell (Aquantia) AQtion
   * - ``mvneta``
     - Marvell Armada, without hardware buffer management
   * - ``enetc``
     - NXP
   * - ``bonding``
     - When every slave supports it

The list is a guide. What counts is what the device reports when it is
attached, and that can depend on its configuration: a ``veth`` with fewer
rx queues than its peer has tx queues reports nothing. ``ena``, ``gve``,
``mana``, ``netvsc``, ``vmxnet3``, ``xen-netfront``, ``igb``, ``igc``,
``ixgbe`` and ``mlx4`` have native XDP without multi-buffer.

Reconcile
~~~~~~~~~

The signed artifact and the TPM measurement cover the script, not a
fixed device inventory, so the devices a upatch runs on change after its
load. :doc:`/reference/cli/upatch-reconcile` runs the script of each
loaded upatch again and makes its device links those of the plan: it
attaches a link the plan names and the upatch lacks, and removes the pin
of a link the plan no longer names, which detaches the program from
that device. A link whose device is gone loses its pin the same way.

A link whose device has moved to another network namespace stays, and
the program with it. So do two links of one program that read as on one
device, since a device that is away reads as here while one here with
its index runs the same program. The script reads the initial
namespace alone, so
no plan names that device any more, and a pass that removed the link
would let root take a program off a device by moving it. ``status``
lists the link under ``PlansApplied`` as kept, with the index the
device has where it is, and the node stays ``ok``. The link goes when
the device is removed or the upatch is unloaded. A device that comes
back is in the plans again, and loses the program if they do not name
it.

Removing a device detaches its XDP link, so ``init`` and ``status`` do
not count XDP link pins as they do other links: they require the
``xdp_prog_<i>`` pin of each XDP program and a link for each other
attach program of the upatch. The location ``status`` and ``upatch
get`` report names the first device still attached and how many more
there are, as in ``xdp/eth0 (+1)``, or ``xdp (waiting for a device)``
when there is none. Links on devices in another network namespace are
counted apart, as in ``xdp/eth0 (+1, 2 away)`` or ``xdp (1 away)``.

A plan names a device by its index, and another device can have that
index by the time the link is made. A pass that attached a link
therefore runs the script a second time and removes each link of the
pass that the second plan does not name, and a load does the same for
its links. A link that reads as on the same device as another link of
its program comes off the same way, as one of the two is on a device
that is away. A device made with the index of a device that is away
therefore gets no link while the kept one exists, and ``status`` lists
it as ``not attached``. Both write the map entries of the second plan
as well.

A script that fails gives no plan, which is not a plan without links.
`A script that fails`_ in the outcomes says what each operation then
does; none of them detaches a program.

Outcomes
~~~~~~~~

The table sums up what each condition does at load and boot restore, at
reconcile and in ``status``. Skipped means the program is not attached
to that device and the operation carries on with the other links;
reconcile tries the device again on its next pass. In the ``status``
column it means that ``PlansApplied`` stays ``OK`` and names the link.
Failed means the operation stops: a load is undone, ``init`` stops with
the register unbound, and a reconcile pass exits 1. The first four
conditions are the refusals ``on_refusal`` decides on.

.. list-table::
   :header-rows: 1
   :widths: 17 15 24 12 12 20

   * - Condition
     - Load category
     - Journal
     - Load and boot restore
     - Reconcile
     - ``status``
   * - No native XDP, such as a bridge
     - ``xdp_native_unsupported``
     - ``xdp: cannot attach to <device> (ifindex <n>): the driver has
       no native XDP``, or ``xdp: skipping ...`` with the same reason
     - Failed for ``"fail"``, skipped for ``"skip"``
     - Skipped, with a warning on every pass for ``"fail"``
     - ``no native XDP``: ``degraded`` for ``"fail"``, skipped for
       ``"skip"``
   * - No multi-buffer support
     - ``xdp_multibuf_unsupported``
     - ``... the device does not report multi-buffer XDP support``
     - Failed for ``"fail"``, skipped for ``"skip"``
     - Skipped, with a warning on every pass for ``"fail"``
     - ``no multi-buffer XDP``: ``degraded`` for ``"fail"``, skipped
       for ``"skip"``
   * - The driver refuses in its current settings
     - ``xdp_driver_refused``
     - ``xdp: the driver of <device> refused the program: <error>``,
       then ``... the driver refuses XDP in its current settings``
     - Failed for ``"fail"``, skipped for ``"skip"``
     - Skipped, with a warning on every pass for ``"fail"``
     - ``not attached`` and ``degraded`` for ``"fail"``; skipped as
       ``refused by its driver`` for ``"skip"``
   * - Another XDP program on the device, in any mode
     - ``xdp_device_occupied``
     - ``... the device runs another XDP program``
     - Failed for ``"fail"``, skipped for ``"skip"``
     - Skipped, without a warning
     - ``another XDP program attached``: ``degraded`` for ``"fail"``,
       skipped for ``"skip"``
   * - A link on another device, or a run outside the initial network
       namespace
     - ``attach_scope_mismatch``
     - ``xdp: cannot attach to <device> (ifindex <n>): the link is not on
       the device it was made for``
     - Failed
     - Failed
     - No condition of its own
   * - The device went away after the script read it
     - none
     - ``xdp: skipping ifindex <n>, a device that is gone``
     - Skipped
     - Skipped
     - None
   * - The plan names no device for a program
     - none
     - ``xdp: the plan names no device for program <i> yet``
     - Loads and waits
     - Attaches when a plan names one
     - ``ok``, location ``xdp (waiting for a device)``
   * - A link the plan no longer names
     - not a load failure
     - ``xdp: <name> detached from ifindex <n>, which its plan no
       longer names``
     - Not checked
     - The pin is removed
     - ``degraded``, ``not in the plan``, until the pass
   * - A link whose device is gone
     - not a load failure
     - ``xdp: removed <pin>, its device is gone``
     - Not checked
     - The pin is removed
     - None
   * - A link whose device is in another network namespace
     - not a load failure
     - none
     - Not checked
     - The link stays
     - ``ok``, ``kept: its device left the namespace``
   * - The archive differs from the loaded payload
     - not a load failure
     - ``upatch reconcile: the archive of <name> is not what was loaded
       (tampered)``
     - Not checked
     - Failed, ``tampered``
     - ``tampered``, ``UpatchesMeasured``
   * - An ``xdp_prog_<i>`` pin is missing
     - not a load failure
     - ``upatch reconcile: a device program of <name>: <error>``
     - Not checked
     - Failed, ``tampered``
     - ``tampered``, ``UpatchesMeasured``
   * - An ``xdp_prog_<i>`` pin holds no XDP program
     - not a load failure
     - The same line
     - Not checked
     - Failed, ``tampered``
     - None: ``status`` checks that the pin exists, not what it holds
   * - The guards refuse the pin or the link
     - not a load failure
     - The same line, or the report message ``the guards refused a
       device link``
     - Not checked
     - Failed, ``lsm_denied``
     - The verdict does not change. The tamper counters count a refusal
       by shirudo's own guards.
   * - The pin cannot be opened for lack of descriptors or memory
     - not a load failure
     - The same line
     - Not checked
     - Failed, ``unknown``
     - None

A script that fails
~~~~~~~~~~~~~~~~~~~

A script fails by an error it raises, by its instruction budget, its
memory limit or its deadline, or by returning a plan shirudo refuses.
No operation reads that as a plan without links:

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Operation
     - With a script that fails
   * - ``upatch load``
     - The load is refused, phase ``attach_plan``, category
       ``attach_script_failed``, before the loader makes a map or a
       program. A plan with a map entry that its map does not take,
       or that owns a map it cannot own, is refused once the loader has
       made the maps, before anything is attached or pinned. A script
       that fails in the second run, after the device links are on,
       undoes the load.
   * - Boot restore
     - The upatch is restored without the links on devices and into
       files and without the map entries of a plan, with the warning
       ``upatch restore: the attach script of <name> failed, so it is
       restored without the links and map entries of a plan``, or for
       such a map entry ``upatch restore: the maps of <name> did not
       take the entries of its plan, so it is restored without the
       links and map entries of a plan``. The next reconcile pass runs
       the script again.
   * - ``upatch reconcile``
     - The map entries and the links of that upatch, on devices and
       into files, stay as they
       are, the pass goes on to the other upatches and then exits 1,
       phase ``attach_plan``, category ``attach_script_failed``. A
       script that fails in the second run, after the pass attached
       device links, takes those links off again, and what the pass did
       by the first plan stays: the map entries it wrote, the links it
       removed and the links into files.
   * - ``status``
     - ``degraded``: ``PlansApplied`` lists the upatch as ``the attach
       script failed``, or names the map that does not take the entries
       of the plan.
   * - ``upatch plan``
     - No plan is printed and the command exits 1 with ``upatch plan:
       '<name>': its attach script failed``. ``--record`` still writes
       the dumps the script made before it failed.

``status`` reports what it finds itself, not the result of a reconcile
pass: it runs each script and compares the plan with the pinned links.
The keepalive carries the verdict of ``status``. A load that fails is
undone, so it does not change the verdict; the journal, the report and
the tree sync report carry the failure. A boot restore that fails
leaves the host ``reboot-pending``. :doc:`/reference/failure-categories`
has the errno and the remedy of each category, and
:doc:`/operate/run/read-status` each reason ``PlansApplied`` gives.

tcx
---

``tcx/ingress`` and ``tcx/egress`` are the sections of a tcx program, a
classifier that runs on every packet a device receives or sends, once
the kernel has built the socket buffer. As with `XDP`_, the section
names no device: the attach script of the upatch returns a plan, and the
target attaches the program to the devices the plan names for it, in
the initial network namespace, at load, at boot restore and at each
``upatch reconcile`` pass. The script, ``on_refusal``, the record of a
refusal, reconcile, a device that left the namespace and a script that
fails work as the XDP section describes. This section gives what
differs.

Direction
~~~~~~~~~

The section is where the direction comes from, and a plan has no field
for it. The kernel binds no classifier to a direction: a program loaded
for ``tcx/ingress`` attaches to egress as well. shirudo creates each
link with the attach type of the signed section, and before it pins the
link it checks that the kernel reports a tcx link on the device the
plan names, in that direction.

``shirudo build`` refuses every other section name of a classifier, as
`Refused sections`_ lists: ``tc`` and ``classifier`` say no direction,
``tc/ingress`` and ``tc/egress`` are the names of programs for a
``cls_bpf`` filter, which shirudo does not attach, and a ``netkit``
program goes on a device type of its own.

A upatch with a tcx program carries an attach script, as one with an XDP
program does, and may hold programs of both directions and XDP programs
beside them. A program whose plan names no device still loads: a pin of
its own, ``tcx_prog_<i>``, keeps it.

Place in the chain
~~~~~~~~~~~~~~~~~~

A device runs up to 63 tcx programs in each direction, one after the
other: the chain of that device and direction. The programs that loaded
upatches have in a chain run in one order. It follows from those
programs alone and does not depend on which upatch loaded first or
which device appeared when:

- A program runs before every tcx program of a upatch it signs that it
  runs before, and after every tcx program of one it signs that it runs
  after.
- Of the programs those orders leave free to run next, the one whose
  upatch name sorts first does, the names compared byte by byte, and of
  two programs of one upatch the one that comes first in the object.

Without a signed order that is the order of the upatch names. To sign
one, declare a ``struct attach_order`` of ``attach.h`` beside the
manifest, with the function of the tcx program and up to four upatch
names in ``before``, in ``after`` or in both:

.. code-block:: c

   const struct attach_order filter_order SEC(".rodata") = {
           .magic = ATTACH_ORDER_MAGIC,
           .version = UPATCH_ATTACH_SCRIPT_VERSION,
           .program = "filter",
           .before = { "edge-meter" },
   };

``filter`` then runs before every tcx program of the upatch
``edge-meter`` in each chain that holds both. An order is of one
program, and the other programs of its upatch keep the place the name
gives them. An order that names a upatch without a program in the
chain says nothing there. :doc:`/reference/formats/upatch-format` has what the build
refuses in a declaration, and ``upatch info`` prints the orders of a
file as ``Runs before:`` and ``Runs after:``.

shirudo reads the chain and creates each link at its place in that
order among the links of loaded upatches that the chain holds. The
kernel takes the link only into the chain that was read, by its
revision, so a chain that changed in between is read again, up to four
times.

A program hands the packet to the next one by returning ``TCX_NEXT``.
Any other return value is the verdict and ends the chain for that
packet: a program that returns ``TCX_PASS`` hides the packet from every
program after it. :doc:`/upatches/write/pitfalls` says what else a tcx
program does not see.

Only a task with runtime authority creates a link on a target, so the
entries of a chain are the links of loaded upatches. shirudo passes over
an entry that is none of them and leaves it where it is.

``upatch load`` holds the orders of a upatch against those of every
loaded upatch, direction by direction, and refuses the upatch with the
failure category ``tcx_order_cycle`` when they form a cycle, where a
program would have to run before one that runs before it. It does so
whatever devices the plans name, since a later plan can put any two
programs of a direction into one chain. ``bpm tree append`` refuses the
same cycle when the upatch is published, among the upatches of the tree
that a node can load together (:doc:`/reference/cli/bpm`).

Links that change place
~~~~~~~~~~~~~~~~~~~~~~~

A link that joins or leaves a chain can change the place of the links
of other upatches there: a upatch is loaded or unloaded, or a plan
starts or stops naming the device. The program that sorts first among
those free to run can be another one with a program in the chain than
without it. In a chain with a program of each of ``a``, ``b`` and
``c``, where ``c`` signs that it runs before ``a``, the order is ``b``,
``c``, ``a``, and without ``c`` it is ``a``, ``b``.

The kernel moves no link within a chain and takes no program into a
chain twice. shirudo therefore removes the pin of a link that is out of
place, waits up to two seconds until the kernel has taken the link out
of the chain, and creates and pins it again at its place, as
``link_<n>`` with the number it had. In between the device runs the
chain without that program, and the packets of that time pass the other
programs alone. The longest run of links that are in order already
stays where it is, so that the fewest links are created again, one
after the other. The journal has a line for each:
``tcx/ingress: <name> moved to its place in the chain of <device>
(ifindex <n>), which ran without the program in between``.

``upatch load``, ``upatch unload``, the purge of a revoked signer's
upatches and the unload of a tree's upatches when the node leaves it do
so once the register holds their event, when the upatch has a tcx
program. Boot restore does so after the last upatch, and every
``upatch reconcile`` pass after the links it attached and removed. A
link created again is no event of the measurement register, as the
links a pass attaches and removes are none.

A link that could not be created again is missing until a reconcile
pass attaches it, which the journal says and ``status`` reports as
``not attached``: its chain filled up in between, or the kernel did not
release the old link in time. A chain that is still out of order is a
difference ``status`` reports as ``out of order in its chain``, and the
next pass tries again.

A full chain
~~~~~~~~~~~~

A tcx attach has one refusal, a chain that already holds 63 programs,
with the failure category ``tcx_chain_full``. ``on_refusal`` decides on
it as on the refusals of an XDP device, and the measurement register
and the eventlog record it as a ``link_refused`` event either way.

``status`` attaches nothing, so it takes a ``"skip"`` link as refused
only while it reads a full chain on the device. A device that lacks the
link with room in its chain is a difference until a pass attaches it.

Pins and location
~~~~~~~~~~~~~~~~~

``init`` and ``status`` require the ``tcx_prog_<i>`` pin of each tcx
program and count none of its link pins, as for XDP. The location names
the direction and the device of the first link, as in
``tcx/ingress/eth0 (+3)``, or ``tcx (waiting for a device)`` when there
is none. A upatch that holds XDP programs too reports the hook of its
first link.

A tcx link follows its device into another network namespace and
reports the index the device has there, which another device can have
here. The chain tells where the link is: the device of this namespace
with that index runs the program when its chain holds the link, and a
link that no chain here holds is on a device that left, and is kept.

What differs from the XDP outcomes
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The rows of `Outcomes`_ that are not about an XDP refusal hold for tcx,
with ``tcx/ingress:`` or ``tcx/egress:`` in place of ``XDP:`` in the
journal and ``tcx_prog_<i>`` in place of ``xdp_prog_<i>``. These are
its own:

.. list-table::
   :header-rows: 1
   :widths: 17 15 24 12 12 20

   * - Condition
     - Load category
     - Journal
     - Load and boot restore
     - Reconcile
     - ``status``
   * - The chain holds 63 programs
     - ``tcx_chain_full``
     - ``tcx/ingress: cannot attach to <device> (ifindex <n>): the chain
       of the device takes no more programs``, or ``tcx/ingress: skipping
       ...`` with the same reason
     - Failed for ``"fail"``, skipped for ``"skip"``
     - Skipped, without a warning
     - ``its chain is full``: ``degraded`` for ``"fail"``, skipped for
       ``"skip"``
   * - A link on another device or in the other direction, or a run
       outside the initial network namespace
     - ``attach_scope_mismatch``
     - ``... the link is not on the device and direction it was made
       for``
     - Failed
     - Failed
     - No condition of its own
   * - The chain changed at each of four tries
     - ``unknown``
     - ``... Device or resource busy``
     - Failed
     - Skipped, with a warning
     - ``not attached`` and ``degraded`` until a pass attaches it
   * - A link is not at its place in the chain
     - None: the load, unload, purge, leave or boot restore that found
       it is done
     - ``tcx/ingress: <name> moved to its place in the chain of
       <device> (ifindex <n>), which ran without the program in
       between``, or a warning that says why it could not be
     - Created again at its place
     - Created again at its place
     - ``out of order in its chain`` and ``degraded`` until a pass
       moves it

Programs that attach nowhere
----------------------------

Two roles are recognized by the program's name, and both must be in
``SEC("syscall")``. Any other ``syscall`` program is refused.

``shirudo_serialize__<map>``
    Renders ``<map>`` into records for export. shirudo pins it at
    ``serializers/<map>`` under the upatch's pin directory, and
    ``shirudo upatch map`` runs it with ``BPF_PROG_TEST_RUN``. The upatch
    must also define the ``shirudo_ser`` output map. One serializer per
    map. :doc:`/upatches/write/maps-arenas-serializers` describes the interface.
``shirudo_test__<id>``
    Pinned as ``test`` and run once with ``BPF_PROG_TEST_RUN`` and a
    zeroed 16-byte context, after all attachments. A negative return fails
    the load. At most one per upatch.

The LSM allows ``BPF_PROG_TEST_RUN`` from userspace only to tasks with
shirudo's runtime authority, so root cannot run a pinned serializer or
test-run program itself.

Refused sections
----------------

``shirudo build`` refuses these sections with the message shown, before
it generates a loader.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Section
     - Message
   * - ``kprobe`` or ``kretprobe`` without a symbol, ``kprobe.multi`` or
       ``kretprobe.multi`` without a function list, other
       ``kprobe.multi*`` and ``kretprobe.multi*`` forms
     - ``unsupported kprobe section '<section>'; use kprobe/<symbol>,
       kretprobe/<symbol>, kprobe.multi/<symbol>[,<symbol>...] or
       kretprobe.multi/<symbol>[,<symbol>...]``
   * - ``kprobe.multi`` or ``kretprobe.multi`` with ``*`` or ``?`` in
       the list
     - ``invalid kprobe multi section '<section>': globs are
       unsupported; name each function``
   * - ``kprobe.multi`` or ``kretprobe.multi`` naming a function twice
     - ``invalid kprobe multi section '<section>': a function is named
       twice``
   * - ``kprobe.multi`` or ``kretprobe.multi`` with an empty name, a
       space, ``|``, a control or a non-ASCII byte in a name, a name of
       512 bytes or more, or more than 1048576 names
     - ``invalid kprobe multi section '<section>'; expected a
       comma-separated list of 1 to 1048576 function names of at most
       511 bytes``
   * - ``uprobe``, ``uprobe.s``, ``uretprobe`` or ``uretprobe.s`` alone
       in a source without an attach script
     - ``program <name> has the section '<section>', which names no
       binary, and no attach script to say which files it goes into;
       declare a struct attach_manifest (attach.h) in the source, or
       name the binary in the section``
   * - ``uprobe.multi`` and ``uretprobe.multi`` without a binary, other
       ``uprobe.*`` and ``uretprobe.*`` forms, ``uprobe.session`` and
       ``uprobe.session.s`` among them
     - ``unsupported uprobe section '<section>'; use
       uprobe[.s]//absolute/path:function[+offset],
       uretprobe[.s]//absolute/path:function,
       uprobe.multi[.s]//absolute/path:function_glob or
       uretprobe.multi[.s]//absolute/path:function_glob, or uprobe[.s]
       or uretprobe[.s] alone for a program the attach script places``
   * - ``uprobe`` or ``uretprobe`` with a relative path, no function or a
       malformed offset
     - ``invalid uprobe section '<section>'; expected
       uprobe[.s]//absolute/path:function[+offset],
       uretprobe[.s]//absolute/path:function or a 0x file offset in place
       of the function``
   * - ``uretprobe`` or ``uretprobe.s`` with ``+<offset>``
     - ``uretprobe offsets are unsupported in section '<section>'``
   * - ``usdt`` without a probe and other ``usdt.*`` forms
     - ``unsupported usdt section '<section>'; use
       usdt[.s]//absolute/path:provider:name``
   * - ``usdt`` or ``usdt.s`` with a relative path, or without a provider
       or a name
     - ``invalid usdt section '<section>'; expected
       usdt[.s]//absolute/path:provider:name``
   * - ``usdt`` on a probe the binary does not have
     - ``usdt probe '<provider>:<name>' not found in <path> (or the ELF
       has no GNU build ID)``
   * - ``usdt`` on a binary of another machine, or with an argument the
       builder cannot read
     - ``usdt probe '<provider>:<name>' in <path>: the binary's machine or
       an argument form is unsupported``
   * - usdt programs on binaries of two machines
     - ``usdt section '<section>': <path> is built for another machine
       than the binaries of the other usdt programs``
   * - usdt programs with more distinct specs than ``__bpf_usdt_specs``
       holds
     - ``the usdt programs need <n> argument specs; define
       BPF_USDT_MAX_SPEC_CNT to at least that before including
       usdt.bpf.h``
   * - usdt programs without ``usdt.bpf.h``
     - ``usdt programs need map __bpf_usdt_specs; include usdt.bpf.h and
       read arguments with bpf_usdt_arg()``
   * - ``sk_skb``, ``sk_skb/*``
     - ``unsupported sk_skb section '<section>'; supported network packet
       sections are cgroup_skb/ingress, cgroup_skb/egress, netfilter,
       xdp.frags, tcx/ingress and tcx/egress``
   * - ``socket``, ``socket_filter`` and their ``/`` forms
     - ``unsupported socket filter section '<section>'; shirudo upatches
       require a pinnable bpf_link lifecycle``
   * - ``cgroup_skb``, ``cgroup/skb``, other ``cgroup_skb/*``
     - ``unsupported cgroup_skb section '<section>'; use cgroup_skb/ingress
       or cgroup_skb/egress``
   * - ``fmod_ret``, ``fmod_ret.s`` without a function
     - ``unsupported fmod_ret section '<section>'; use fmod_ret/<symbol> or
       fmod_ret.s/<symbol>``
   * - ``xdp``, ``xdp/*``, ``xdp.frags/*``
     - ``unsupported section '<section>'; an XDP program takes the
       section xdp.frags, and the attach script of its upatch says which
       devices it goes on``
   * - ``tc``, ``tc/*``, ``tcx``, other ``tcx/*``, ``classifier``,
       ``action``
     - ``unsupported section '<section>'; a tcx program takes the
       section tcx/ingress or tcx/egress, and the attach script of its
       upatch says which devices it goes on``
   * - every other section, ``tp/``, ``raw_tp/`` and ``netkit/`` among
       them
     - ``unsupported section '<section>'; supported are fentry, fexit,
       fmod_ret, lsm, tp_btf, kprobe, kretprobe, kprobe.multi,
       kretprobe.multi, uprobe[.s], uretprobe[.s], uprobe.multi[.s],
       uretprobe.multi[.s], usdt[.s], cgroup_skb, netfilter, xdp.frags,
       tcx/ingress and tcx/egress``
   * - ``syscall`` with another program name
     - ``SEC("syscall") program '<name>' must be named shirudo_test__<id>``

Attach-scope check
------------------

The site a kprobe, uprobe, cgroup or netfilter program attaches at depends
on state that root can arrange on the target: the mount of
``/sys/fs/cgroup``, the network namespace of the loading process, the
sysfs files that name the kprobe and uprobe PMUs. Before shirudo pins a
link, it asks the kernel about the link and compares the answer with the
signed metadata, and for a device link with the device its plan names:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Kind
     - The kernel must report
   * - ``cgroup_skb``
     - a cgroup link on cgroup id 1, the root of the unified hierarchy
   * - ``netfilter``
     - a netfilter link for IPv6, pre-routing, priority -450, created by a
       task in the initial network namespace
   * - ``kprobe``, ``kretprobe``
     - a perf event link of the kprobe or kretprobe type, with the same
       symbol and offset
   * - ``kprobe.multi``, ``kretprobe.multi``
     - a kprobe multi link with the same symbol count and direction
   * - ``uprobe``, ``uretprobe``
     - a perf event link of the uprobe or uretprobe type, with the recorded
       file offset and no reference counter. Not the file name: the
       descriptor the event was opened through fixes the inode, and the
       name the kernel reports can differ from the signed path by a
       symlink
   * - ``uprobe``, ``uretprobe`` by plan
     - a perf event link of the uprobe or uretprobe type, with the offset
       and the cookie of the plan's link and no reference counter
   * - ``uprobe.multi``, ``uretprobe.multi``
     - a uprobe multi link with as many offsets as recorded and the same
       direction
   * - ``usdt``
     - a uprobe multi link for entry with the recorded offsets, semaphore
       offsets and cookies, site by site
   * - ``xdp.frags``
     - an XDP link on the device the plan names
   * - ``tcx/ingress``, ``tcx/egress``
     - a tcx link on the device the plan names, with the attach type of
       the section
   * - ``fmod_ret``
     - a tracing link with attach type ``BPF_MODIFY_RETURN``
   * - ``fentry``, ``fexit``, ``lsm``, ``tp_btf``
     - a tracing or raw tracepoint link

On a mismatch shirudo closes the link, which detaches it, removes the pins
this load made and fails with ``attach_scope_mismatch`` in phase
``link_create``.

Missing attach targets
----------------------

``attach_target_missing`` reports a site that does not exist on this
target: a ``kprobe`` symbol that kallsyms does not list, often because the
module that holds it is not loaded, a kernel without the kprobe PMU, a
missing ``/sys/fs/cgroup``, the binary of a uprobe, uretprobe, their
multi forms or a usdt program that is not there, or the file of a
``"fail"`` link of a plan that is not there. ``shirudo upatch load``
exits with status 1 for it, as for any other refusal.

The BTF-based kinds never report it. ``fentry``, ``fexit``, ``fmod_ret``,
``lsm`` and ``tp_btf`` targets are looked up inside the signed loader, and
a missing one fails the load as ``verifier_rejected`` in phase
``payload_load`` with errno ``ENOENT``.

``bpm tree sync`` treats an ``add`` that fails with
``attach_target_missing`` as applied: it logs ``bpm tree: skipped <id>:
module not loaded``, measures the operation and moves past it, and does
not retry it when the module loads later. ``bpm install`` and ``bpm
upgrade`` fail and roll back instead. Narrow tree selectors keep an entry
away from targets that lack its site.

Related
-------

- :doc:`/upatches/learn/concepts` for the roles, pins and names
- :doc:`/upatches/test/debugging` for every failure category of a load
- :doc:`/internals/kernel-interfaces` for the system calls in detail

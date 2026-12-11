..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: upatch authors

Pitfalls
========

A program that loads and runs can still miss the events it is meant to
see, decide on data that is not what it looks like, or let through what
it is meant to refuse. Neither the verifier nor a test in a quiet VM
shows any of it. This page lists what the kernel does that a upatch has
to plan for, for the attach kinds ``shirudo build`` accepts.
:doc:`memory-consistency/hazards` covers the runs that interleave.

.. _runs-the-kernel-skips:

Runs the kernel skips
---------------------

The kernel skips some runs of a program. It counts most in the program's
``recursion_misses``, which ``struct bpf_prog_info`` reports, and some in
the link, which ``struct bpf_link_info`` reports:

- A ``kprobe``, ``kretprobe``, ``kprobe.multi`` or ``kretprobe.multi``
  run, while another program of these four kinds runs on the CPU, and
  while the CPU is in a ``bpf()`` call that looks up, updates or deletes
  a map element from userspace, as shirudo makes when it reads a
  upatch's maps. A ``kprobe`` hit inside the handler of another
  ``kprobe`` is missed by the kprobe itself, and counted in the link's
  ``perf_event.kprobe.missed``.
- A ``kprobe.multi`` or ``kretprobe.multi`` hit while ftrace already
  traces a function in the same context on the CPU, such as a watched
  function the program calls itself, and the return of a function a
  ``kretprobe.multi`` watches when the task's return stack is full. The
  kernel counts neither. A return it has no room to keep the probe's
  data for is counted in the link's ``kprobe_multi.missed``, which
  ``struct bpf_link_info`` reports, not in ``recursion_misses``.
- An ``fentry``, ``fexit``, ``fmod_ret`` or ``tp_btf`` run of a program
  that is already running on the CPU: one a preempted task left there
  with preemptible RCU, or one an NMI interrupted.
- The return of a function a ``kretprobe`` watches, when more calls of
  it are in flight than the probe has instances for: the larger of 10
  and twice the number of CPUs. The link's ``perf_event.kprobe.missed``
  counts it.
- The return of a function a ``uretprobe``, a ``uretprobe.multi`` or
  their ``.s`` forms watch, when the task already waits on the returns of
  64 calls that return probes watch, and the return of a function that
  leaves by ``longjmp()`` or ends the thread. The kernel logs the first
  case, rate-limited, and counts neither.

A detector built on these kinds can therefore miss the event it looks
for, and a count it keeps is a lower bound. ``lsm``, ``xdp``, ``tcx``,
``cgroup_skb`` and ``netfilter`` programs are never skipped.

``shirudo status`` shows, in its ``MISSED`` column and ``missed_runs``,
the sum of what the kernel counts for each upatch: every program's
``recursion_misses`` and every kprobe link's own counter, and ``shirudo
upatch get`` shows it per program. For a uprobe kind, ``usdt`` among
them, it shows ``none`` and ``null``, as the kernel counts none of the
runs it skips, and the sum leaves out what the kernel does not count for
the others either.

A ``usdt`` program sees only the probes of the binary its section names:
a process that runs another copy of it, a statically linked build or a
library the binary loads is not probed. A probe with a semaphore runs the
code that prepares its arguments only while the semaphore is above zero,
which the kernel keeps while the upatch is loaded, so an application that
reads its own semaphore behaves differently while it is.

Enforce in lsm programs
-----------------------

``fmod_ret`` refuses a call when its program returns non-zero. A run the
kernel skips returns nothing, and the call goes through as if the
program had returned 0. Another task can make that happen on purpose: it
calls the function on a CPU where a run of the program waits, which an
``fmod_ret.s`` run that sleeps leaves on any kernel and a preempted
``fmod_ret`` run with preemptible RCU. Refuse an operation in an ``lsm``
program, which the kernel runs every time its hook is reached, and keep
``fmod_ret`` for functions no LSM hook covers, knowing that it can be
bypassed.

LSM hook order and outcome
--------------------------

``security_<hook>()`` calls the LSMs in the order ``lsm=`` or
``CONFIG_LSM`` gives and stops at the first one that refuses. An ``lsm``
program never sees an operation that an LSM before the BPF LSM refused,
such as SELinux, AppArmor or Landlock, and a refusal by the program
keeps the LSMs after it from seeing it. Hooks that return nothing run
every LSM.

A hook runs before the operation it guards, which can still fail after
it: an LSM later in the order refuses it, memory runs out, the network
does not answer. A record taken in ``socket_connect`` or ``file_open``
is of an attempt. Where the outcome matters, take it from a hook the
kernel calls afterwards, such as ``socket_post_create`` or
``bprm_committed_creds``.

.. _hook-arguments-null:

Hook arguments that are NULL
----------------------------

The verifier takes a pointer argument of an ``lsm`` hook for a valid
object. It removes a comparison of the argument with ``NULL`` as dead
code, and the branch that depends on it. For a few arguments the kernel
tells it otherwise, such as the ``file`` of ``mmap_file``. For the
others it does not know of a caller that passes ``NULL``. The ``cred``
of ``task_kill`` is one: it is ``NULL`` when the current task sends the
signal, and a program that tests ``if (cred)`` takes that branch every
time. The program loads, and nothing reports the check it lost.

Read the kernel's callers of a hook before deciding on a pointer
argument. Compare one that can be ``NULL`` through ``bpf_rdonly_cast()``,
whose result the verifier takes for possibly ``NULL``:

.. code-block:: c

   cred = bpf_rdonly_cast(cred, bpf_core_type_id_kernel(struct cred));
   if (cred)
           return 0;

The current task in a softirq
-----------------------------

``cgroup_skb`` ingress, ``tcx/ingress``, ``netfilter`` and the socket
hooks the network stack calls on receive run in a softirq, on top of
whatever task the CPU was running. There ``bpf_get_current_pid_tgid()``,
``bpf_get_current_task_btf()``, ``bpf_get_current_comm()`` and
``bpf_get_current_cgroup_id()`` describe that task, not the packet.
Attribute a packet by its socket, with ``bpf_skb_cgroup_id()`` or
socket storage, and keep such programs off task storage. An ``xdp``
program runs there too, before the packet has a socket, so nothing
attributes it: decide on the packet alone. A ``tcx/egress`` program runs
in the task that sends only for a packet the task's own call transmits.
A retransmission, a packet sent when an acknowledgment arrives and a
forwarded packet leave from a softirq, so attribute by the socket there
as well.

What an xdp program does not see
--------------------------------

``xdp`` runs in the driver on receive, before the kernel builds an
``sk_buff``:

- It sees what a device receives, not what the host sends out of it. On
  a veth pair with one endpoint attached, it sees only what arrives at
  that endpoint.
- It sees only the devices it is attached to, and a device with no program
  passes everything. :doc:`attach-kinds` says which devices are selected
  and when.
- It sees packets as they arrive, before GRO joins them, so a transfer
  is many runs.
- A VLAN tag the NIC stripped is not in the packet.
- Direct packet access reaches only a packet's first buffer. Every
  ``xdp.frags`` program is loaded with multi-buffer support, so on a large
  MTU the rest of a frame is in fragments and ``ctx->data_end`` stops at the
  first one. Read past it with ``bpf_xdp_load_bytes()``, and take the frame's
  length from ``bpf_xdp_get_buff_len()``.

What a tcx program does not see
-------------------------------

``tcx`` runs in the network stack, on the socket buffer, at the device:
ingress before the protocols see a received packet, egress before the
queueing discipline of the device takes a sent one.

- An ingress program does not see what XDP took first: a frame an
  ``xdp`` program dropped, sent back out of the device (``XDP_TX``) or
  redirected never gets a socket buffer.
- An egress program sees what the stack hands to the device, not every
  frame that leaves it. A frame XDP transmits (``XDP_TX``,
  ``XDP_REDIRECT``), an ``AF_XDP`` socket sends or an ``AF_PACKET``
  socket sends with ``PACKET_QDISC_BYPASS`` goes to the driver past the
  chain.
- It runs once for each device of a stack that the plan names. A packet
  through a VLAN device on a bond passes the chain of the VLAN device,
  of the bond and of the port, so a count kept on all three counts it
  three times.
- It sees packets as the stack holds them: after GRO has joined
  received segments and before a sent packet is segmented, so one run
  can stand for many frames on the wire, and ``skb->len`` can exceed
  the MTU. ``skb->gso_segs`` has the number of segments.
- Direct packet access reaches the linear part of the buffer. Read the
  rest with ``bpf_skb_load_bytes()``, or pull it in with
  ``bpf_skb_pull_data()``.
- It runs only for packets that reach it in the chain. A program earlier
  in the chain that returns a verdict, ``TCX_PASS``, ``TCX_DROP`` or
  ``TCX_REDIRECT``, ends the chain for that packet. Return ``TCX_NEXT``
  for a packet the program does not decide on, and do not rely on being
  first: the programs of loaded upatches run in the order their signed
  orders and their upatch names give (:doc:`attach-kinds`).
- It misses the packets of the moment in which shirudo creates its link
  again. A link of another upatch that joins or leaves the chain can
  change the place of the program, and the kernel moves no link:
  shirudo removes the link and attaches the program again at its place,
  and the device runs the rest of the chain meanwhile. A program that
  refuses packets lets those of that moment through, and a count it
  keeps misses them.
- It sees only the devices it is attached to, in the initial network
  namespace, like an ``xdp`` program.

What a uprobe program by plan does not see
------------------------------------------

A ``uprobe`` or ``uretprobe`` program whose section names no binary
runs in the files its attach script gives it a link in
(:doc:`attach-kinds`), and the kernel skips its runs as it does those
of any uprobe:

- It sees only the processes that run a file with a link. A build of
  the library that the script has no link for, a copy at another path
  and a copy inside a container's file system have none, and a process
  that maps one runs the code without the program.
- It misses the processes that start on a replaced file before the next
  reconcile pass, up to 60 seconds, and those that start between boot
  and the first pass, since the initrd rarely holds the file. A process
  that maps a file without a link keeps running without the program
  until the pass has put the link in.
- It reads its cookie as the link of the file gives it. A program that
  takes an offset or a size from the cookie trusts the table of the
  attach script for every build, and a wrong row reads or writes at the
  wrong place in every process of that build.

A upatch that refuses what the program would see refuses the file
without a link as well, in an ``lsm`` program, or it holds only the
processes that happen to run a file it knows.

RCU pointers in sleepable programs
----------------------------------

In a sleepable program, a pointer read from a field the kernel protects
with RCU, such as ``task->real_parent``, is trusted only between
``bpf_rcu_read_lock()`` and ``bpf_rcu_read_unlock()``. Outside them the
verifier marks it untrusted: a load through it becomes a read that
tolerates a fault and can return memory the kernel freed and reused, and
a kfunc that needs a trusted argument refuses it. Walk such pointers
inside the lock and copy out what the program needs.

Map updates that fail
---------------------

``bpf_map_update_elem()`` and ``bpf_map_delete_elem()`` on a hash map
take a lock on the key's bucket and fail with ``-EDEADLK`` or
``-ETIMEDOUT`` when a run nests on a CPU that holds it, as a ``kprobe``
or an NMI inside another update can. An update of a new key fails with
``-E2BIG`` when the map is full. Check the result and count the
failures, or the program loses records without a trace.

An LRU hash map never fails for lack of room, but it keeps part of its
free elements on each CPU's own list and evicts from the shared lists
once these run short, so an insert can evict an entry before the map is
full. Size it with room to spare, and expect a lookup to miss a key that
was inserted earlier.

Values userspace writes
-----------------------

An update of an array map element from userspace copies the value
without a lock, so a program that reads it meanwhile can see part of the
old value and part of the new one. Give the value a ``struct
bpf_spin_lock`` and update it with ``BPF_F_LOCK``, read it under
``bpf_spin_lock()``, or have userspace write a fresh element and switch
an index to it.

Attach points that miss calls
-----------------------------

A ``kprobe`` on a function the compiler inlined into some of its
callers fires only for the calls that reach the out-of-line copy, and a
kernel built with another configuration or compiler inlines differently.
An ``fentry`` on a function without a BTF entry fails to attach, which
is the better failure. A probe on a system call's entry point misses the
same operation started through ``io_uring`` or from inside the kernel;
an LSM hook sits on the operation itself. Prefer ``lsm``, ``tp_btf`` and
``fentry`` to ``kprobe``, and test that a detector fires on the kernel it
ships to: a probe that never fires looks the same as no attack.

Related
-------

- :doc:`attach-kinds` for each attach kind and what the kernel needs for it
- :doc:`memory-consistency/hazards` for runs that interleave
- :doc:`maps-arenas-serializers` for the maps a upatch keeps state in

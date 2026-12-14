..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo upatch reconcile
========================

Run the attach script of each loaded upatch that has one, make its map
entries and its links on devices and into files those of the plan, and
label the files the plan names.

Runs on: target, as root with the runtime binary, after ``init`` has
finished on the root file system. Requires: the sealed ``.bpf`` keyring.
Changes measured state: only for a link that a device or a file
refuses, by one ``link_refused`` event per boot for each program and
failure category of a upatch.

Usage
-----

.. code-block:: none

   shirudo upatch reconcile [--report <path>]

Description
-----------

``reconcile`` runs one pass and exits. systemd starts it:
``shirudo-xdp-reconcile.socket`` when the kernel reports a change of a
network device or of one of its addresses, and
``shirudo-xdp-reconcile.timer`` 60 seconds after the previous pass
(:doc:`/reference/systemd-units`). Started with the socket, ``shirudo``
first drops the reports queued on it and waits until none arrived for
100 ms, a second at most, so that a burst of changes is one pass. A pass
is not told which device changed: every attach script reads all devices.

For every upatch pinned under ``/run/shirudo/bpffs/upatches/`` that has
an XDP or a tcx program, or a uprobe or uretprobe program without a
binary, and for every other one whose sealed archive
has an attach script, it hashes the sealed archive, compares the result
with the pinned payload, and runs the attach script of that archive for
its plan (:doc:`/upatches/write/attach-scripts`). A pass leaves a upatch
without such a program alone when its archive is gone or shows no
script. When a map of the upatch does
not answer an entry of the plan with its value, or a map the plan owns
holds an entry the plan does not name, the pass writes the entries of
the plan into the maps and then deletes every other entry of each map
the plan owns, under the register lock and before it attaches a link.
It writes and deletes nothing else: an entry no plan names any more
stays in a map the plan does not own. Under the same lock it ORs the
policy bits of the plan into the label of each file that lacks one
(:ref:`attach-script-labels`), with a line in the journal for each path
it labeled a file at. It writes no label that holds its bits, clears no
bit, and says nothing of a path that names no file. A file it cannot
label is a warning, and the pass goes on. It then compares the links of
the plan with the device links pinned for the upatch:

.. list-table::
   :header-rows: 1
   :widths: 42 58

   * - A link
     - ``reconcile``
   * - The plan names it and it is pinned
     - Leaves it.
   * - The plan names it and it is not pinned
     - Attaches it and pins it as the next ``link_<n>``, a tcx link at
       its place in the chain of the device. A device that runs another
       XDP program is left as it is,
       and so is a tcx chain that is full: a program on a device is
       never replaced.
   * - It is pinned and the plan does not name it
     - Removes the pin, which detaches the program from the device.
   * - It is pinned and its device is gone
     - Removes the pin.
   * - It is pinned and its device has moved to another network
       namespace
     - Leaves it. The program stays on the device where it is, and
       ``status`` lists the link as kept.
   * - It is pinned, the plan does not name it, and a second link of
       its program reads as on the same device
     - Leaves both, with a warning. One of the two is on a device that
       moved away and has that index where it is, and the pass cannot
       tell which.

A pass that attached a link, or whose plan has map entries, runs the
script a second time under the register lock. It removes each link of
this pass that the second plan does not name, whose device is no
longer here, or that reads as on the same device as another link of
its program, and writes the map entries of the second plan: a plan
names a device by its index, which another device can have by the time
the link is made or the entry is written. A script that fails in that
run confirms none of the links: the pass removes those it attached,
and what it did by the first plan stays, the map entries it wrote, the
links it removed and the links into files.

A pass that cannot read where the links it attached are removes them
unread and stops in the phase ``link_create``: a link nothing confirmed
does not stay for the next pass.

A upatch with a uprobe or uretprobe program that names no binary has
links into files as well. The pass opens each file its plan names,
reads the build ID, and compares the plan with the links pinned for the
upatch (:doc:`/upatches/write/attach-kinds`):

.. list-table::
   :header-rows: 1
   :widths: 42 58

   * - A link into a file
     - ``reconcile``
   * - The plan names it and the file at its path holds it
     - Leaves it.
   * - The plan names it, the path names a file of its build, and that
       file does not hold it
     - Attaches it there and pins it. A link that a file the path named
       before holds stays as well.
   * - The plan names it and the path names no file of its build
     - Attaches nothing, and leaves the link where an earlier file
       holds it.
   * - It is pinned and the plan does not name it
     - Removes the pin, which takes the probe out of its file.

A file of a link's build can still refuse the link:
``uprobe_site_mismatch`` when the offset lies outside the file or the
file does not hold the bytes the link expects there,
``uprobe_refused`` when the kernel takes no probe at the offset, and
``attach_target_overlay`` when the file is on overlayfs. The
pass does not stop for it, whatever the link's ``on_refusal``. It
records the refusal as described below, attaches the other links and
tries the link again each time it runs. ``status`` counts such a link
as a difference when its ``on_refusal`` is ``"fail"`` and as an
exception when it is ``"skip"``.

After the last upatch, a pass looks at each tcx chain that holds a link
of a loaded upatch. A link that is not at the place the signed orders
and the upatch names give it is created again there, under the register
lock: its pin is removed, and once the kernel has taken the link out of
the chain the program is attached and pinned again under the same
``link_<n>``. The device runs without that program in between, and the
journal has a line for each link (:doc:`/upatches/write/attach-kinds`).
A pass finds such a link where a link it attached or removed changed
the place of others, and where a load, an unload or a purge could not
move one.

A pass that has nothing to do does not take the register lock. A link
whose device keeps refusing is not nothing to do: every pass takes the
lock, checks the archive again and retries it, each time a device
changes and every 60 seconds from the timer. It logs a warning each
time for a link whose ``on_refusal`` is ``"fail"``, unless the device
runs another XDP program or its tcx chain is full. ``status`` reports such a device under
``PlansApplied``, and it is for the operator to end, as
:doc:`/operate/run/read-status` describes. A file that lacks a policy
bit of the plan and cannot be labeled is the same: every pass takes the
lock and logs its warning.

A script that fails gives no plan. The map entries and the links of
its upatch stay as they are, the pass goes on to the other
upatches and then exits 1, with the phase ``attach_plan`` and the
category ``attach_script_failed``. A plan with an entry that a map of
the upatch does not take, or that owns a map it cannot own, is a script
that failed, and changes no entry. A write or a delete that the kernel
refuses, such as a new key for a hash map that is full, stops the pass
in the phase ``attach_plan`` with the kernel's error, and what the pass
wrote and deleted before it stays.

The map entries a pass writes and deletes, the files it labels and the
links it attaches and removes add no event to the register: the
measured state is the upatch, not the devices it reaches. A link that
its device refuses, or that a file of its build refuses, is recorded,
whatever its ``on_refusal``. The pass
extends the register with a ``link_refused`` event and appends its
record (:doc:`/reference/eventlog`), once per boot for each upatch,
program and failure category, with the first device or file that
refused. A link whose path holds no file of its build is no refusal
and adds no record. A
refusal that the load or an earlier pass recorded adds nothing, so a
device or a file that keeps refusing costs one record a boot. Boot restore
records none, so the first pass after ``init`` records a refusal that
still stands. A record that ``eventlog.max_bytes`` leaves no room for is
not written: the pass keeps the links it attached, goes on to the other
upatches and then exits 1, with the phase ``tpm_extend`` and the
category ``eventlog_full``, and every pass after it meets the refusal
again until the limit is raised. A record that cannot be extended or
appended stops the pass in the phase ``tpm_extend``, with ``tampered``
when the register is not the one ``init`` bound and ``tpm_error``
otherwise, and so do settings that cannot be read, which leave
``eventlog.max_bytes`` unknown, with ``unknown``. A pass that stops
while it attaches records the refusals it met before that.

The ``tpm`` object of the report (:ref:`upatch-report`) is ``null``
unless the pass finished and recorded a refused link. It then carries
the register value after the last such record.

Every upatch is checked before any is attached. An archive that differs
from what the records say was loaded stops the pass with ``tampered``,
and no upatch gets a new link until that is resolved. A pin directory
that cannot be read, for a reason other than its absence, stops the pass
with ``unknown`` in ``pre_flight``. Pins of a load
still in progress, or of one that stopped before its record, are skipped,
as is a upatch unloaded or replaced during the pass; ``status`` reports
a load that stopped under ``UpatchesMeasured``.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 18 12 12 58

   * - Option
     - Argument
     - Default
     - Description
   * - ``--report``
     - path
     - none
     - Write the operation report as JSON, ``-`` for standard output.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 12 88

   * - Status
     - Meaning
   * - 0
     - The pass finished. A device that refuses the program, or went
       away during the pass, is left for the next pass and does not
       change the status.
   * - 1
     - The pass stopped, an attach script failed, or the eventlog had no
       room for the record of a refused link: see the category in the
       report.
   * - 2
     - A usage error.

See also
--------

- :doc:`/reference/failure-categories`
- :doc:`/upatches/write/attach-kinds`
- :doc:`/upatches/write/attach-scripts`

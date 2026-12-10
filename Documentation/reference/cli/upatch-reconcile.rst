..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo upatch reconcile
========================

Run the attach script of each loaded upatch that has an XDP program and
make its device links those of the plan.

Runs on: target, as root with the runtime binary, after ``init`` has
finished on the root file system. Requires: the sealed ``.bpf`` keyring.
Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo upatch reconcile [--report <path>]

Description
-----------

``reconcile`` runs one pass and exits. For every upatch with an XDP
program pinned under ``/run/shirudo/bpffs/upatches/``, it hashes the
sealed archive, compares the result with the pinned payload, and runs
the attach script of that archive for its plan
(:doc:`/upatches/write/attach-scripts`). It then compares the links of
the plan with the device links pinned for the upatch:

.. list-table::
   :header-rows: 1
   :widths: 42 58

   * - A link
     - ``reconcile``
   * - The plan names it and it is pinned
     - Leaves it.
   * - The plan names it and it is not pinned
     - Attaches it and pins it as the next ``link_<n>``. A device that
       runs another XDP program is left as it is: a program on a device
       is never replaced.
   * - It is pinned and the plan does not name it
     - Removes the pin, which detaches the program from the device.
   * - It is pinned and its device is gone, or has moved to another
       network namespace
     - Removes the pin.

A pass that attached a link runs the script a second time under the
register lock and removes each link of this pass that the second plan
does not name, or whose device is no longer here: a plan names a device
by its index, which another device can have by the time the link is
made. A script that fails in that run confirms none of them.

A pass that cannot read where the links it attached are removes them
unread and stops in the phase ``link_create``: a link nothing confirmed
does not stay for the next pass.

A pass that has nothing to do does not take the register lock. A link
whose device keeps refusing is not nothing to do: every pass takes the
lock, checks the archive again and retries it, on each udev event for
the device and every 60 seconds from the timer. It logs a warning each
time for a link whose ``on_refusal`` is ``"fail"``, unless the device
runs another XDP program. ``status`` reports such a device under
``XdpCovered``, and it is for the operator to end, as
:doc:`/operate/run/read-status` describes.

A script that fails gives no plan. The device links of its upatch stay
as they are, the pass goes on to the other upatches and then exits 1,
with the phase ``attach_plan`` and the category
``attach_script_failed``.

``reconcile`` adds no event to the register: the measured state is the
upatch, not the devices it reaches.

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
     - The pass stopped, or an attach script failed: see the category in
       the report.
   * - 2
     - A usage error.

See also
--------

- :doc:`/reference/failure-categories`
- :doc:`/upatches/write/attach-kinds`
- :doc:`/upatches/write/attach-scripts`

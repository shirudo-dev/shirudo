..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo upatch get
==================

Describe a loaded upatch as the kernel holds it: when it was loaded,
its payload, its programs with where they attach, its links on devices
and into files and its pinned maps, with the program source from BTF
line info on request.

Runs on: target, as root with the runtime binary. Requires: the upatch is
loaded. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo upatch get <name> [--json] [--show-full] [--source]

Description
-----------

``get`` describes the upatch ``<name>`` while it has a pin directory,
the test ``upatch list`` and ``status`` take for loaded:

- ``Location`` and ``Program ID``: the attach point of its first link in
  ``SEC()`` form, for example ``fentry/do_nanosleep``, and its program's
  ID, ``?`` when they cannot be read, or ``none`` for a upatch of
  serializers and maps alone, which attaches nothing. A ``uprobe`` or
  ``uretprobe`` is named by its signed path and file offset,
  ``uprobe/<path>+0x<offset>``.
- ``Loaded at`` and ``Age``: the change time of the pin directory and the
  time since.
- ``Payload sha256``: the digest recorded on the pin.
- ``Missed runs``: the runs of its programs the kernel skipped since the
  load, summed over every link of a kind that counts them; ``none`` for
  a upatch of no such kind, ``?`` when a link or program cannot be read.
  :ref:`runs-the-kernel-skips` says which kinds count and what.
- ``Programs``: a table of every link, with LOCATION, PROGRAM ID and
  MISSED, ``none`` in MISSED for a link of a kind that does not count.
- ``Device links``, for a upatch with a device program: a table with
  one row for each link the plan of its attach script names and each
  device link it holds. ``get`` runs the script for the plan, as
  ``status`` does, and changes no link. `Device links`_ lists the
  columns and the states.
- ``Uprobe links``, for a upatch with a uprobe or uretprobe program
  that names no binary: a table with one row for each link into a file
  the plan names and each such link the upatch holds that the plan does
  not name. `Uprobe links`_ lists the columns and the states.
- ``Maps``: a table of every pinned map, with NAME, TYPE, MAX ENTRIES and
  ENTRIES. ENTRIES counts the entries read, at most 256 unless
  ``--show-full``, with ``+`` when there are more; ``none`` for a map read
  through its serializer or of a type shirudo cannot read, ``?`` when the
  read fails. ``upatch map`` and ``--json`` show the contents.
- with ``--source``, the source lines from the program's BTF line info,
  which the signed loader installed. They are exact but cover only the
  lines the compiler kept.

``get`` reads serializer-backed maps without draining them, so it does not
take records from the export timer. It uses only reads the LSM allows to
the runtime binary.

Device links
------------

.. list-table::
   :header-rows: 1
   :widths: 18 18 64

   * - Column
     - JSON key
     - Content
   * - ``PROGRAM``
     - ``program``
     - The function of the program.
   * - ``SECTION``
     - ``section``
     - Its signed section name, which says the hook and the direction:
       ``tcx/ingress``, ``tcx/egress``, ``xdp`` or ``xdp.frags``.
   * - ``DEVICE``
     - ``device``
     - The name of the device. ``none``, in JSON ``null``, for a device
       in another network namespace, ``?`` for one whose name cannot be
       read.
   * - ``IFINDEX``
     - ``ifindex``
     - The index of the device, in the namespace it is in.
   * - ``STATE``
     - ``state``
     - One of the states below.
   * - ``POSITION``
     - ``position``
     - The place of an attached tcx link in the chain of its device and
       direction, from 1. ``none``, in JSON ``null``, for any other
       link.
   * - ``REASON``
     - ``reason``
     - Why a link is not attached or not in the plan, in the words
       ``status`` gives under ``PlansApplied``. ``none``, in JSON
       ``null``, for a link that is attached or away.

.. list-table::
   :header-rows: 1
   :widths: 18 82

   * - State
     - Meaning
   * - ``attached``
     - The upatch holds the link, and the plan names the device for the
       program.
   * - ``pending``
     - The plan names the device, the upatch holds no link on it, and
       the device shows no reason. The next pass of
       ``upatch reconcile`` attaches it.
   * - ``refused``
     - The plan names the device, the upatch holds no link on it, and
       the device shows why: another XDP program is attached, it has no
       native or no multi-buffer XDP, or its tcx chain is full.
   * - ``skipped``
     - As ``refused``, for a link the plan gives ``on_refusal = "skip"``,
       also when the records of the boot hold its driver's refusal. The
       plan is applied without it.
   * - ``unplanned``
     - The upatch holds a link on a device the plan does not name for
       the program. The next pass removes it.
   * - ``away``
     - The upatch holds the link, and its device is in another network
       namespace. The link stays until the device is gone.

The rows come pinned links first, by program and then by device index,
then the links no pin holds, in the order of the plan. A link whose
device is gone has no row. ``Device links (0):`` with
``unavailable: <reason>`` stands in place of the table when the links
cannot be read: the records of the boot do not hold the upatch, its
archive is not what was loaded, its attach script failed, or the command
does not run in the initial network namespace.

Uprobe links
------------

.. list-table::
   :header-rows: 1
   :widths: 18 18 64

   * - Column
     - JSON key
     - Content
   * - ``PROGRAM``
     - ``program``
     - The function of the program. ``?``, in JSON ``null``, for a link
       the plan does not name that holds no program of the upatch.
   * - ``SECTION``
     - ``section``
     - Its signed section name: ``uprobe``, ``uretprobe`` or a ``.s``
       form. ``?``, in JSON ``null``, where the program is.
   * - ``OFFSET``
     - ``offset``
     - The file offset of the probe, in hex in the table and a number
       in JSON.
   * - ``COOKIE``
     - ``cookie``
     - The cookie of the link, in hex in the table and a number in
       JSON.
   * - ``STATE``
     - ``state``
     - One of the states below.
   * - ``BUILD ID``
     - ``build_id``
     - The GNU build ID the link names, in hex. ``?``, in JSON
       ``null``, for a link the plan does not name: the kernel reports
       neither the file nor the build of a link.
   * - ``FILE``
     - ``file``
     - The path the link names. ``?``, in JSON ``null``, for a link the
       plan does not name.
   * - ``REASON``
     - ``reason``
     - Why a link is not attached or not in the plan. ``none``, in JSON
       ``null``, for a link that is attached.

.. list-table::
   :header-rows: 1
   :widths: 18 82

   * - State
     - Meaning
   * - ``attached``
     - The upatch holds the link in the file the path names. While the
       path names no file of the link's build, it holds the link in a
       file the path named before.
   * - ``pending``
     - The plan names the link and the upatch does not hold it in the
       file at the path. With the reason ``not attached`` the file has
       the link's build, and the next pass of ``upatch reconcile``
       attaches the link, or tries again where the kernel took no
       probe at the offset. With ``its file is absent``, ``its file is
       of another build``, ``its path names no regular file`` or ``its
       file cannot be read`` the link waits for a file of its build.
   * - ``refused``
     - The file has the link's build and not the bytes the link expects
       at its offset, or the offset lies outside it, with the reason
       ``its file does not hold what the link expects at its offset``,
       or the file is on overlayfs, with ``its file is on overlayfs``.
       Each pass tries the link again.
   * - ``skipped``
     - The plan gives the link ``on_refusal = "skip"`` and is applied
       without it. Either the path names no file of the link's build,
       with one of the first three reasons of a link that waits. Or the
       file of its build refuses the link, with the reason of
       ``refused``, or with ``refused by the kernel`` once this boot's
       eventlog holds a ``link_refused`` record with ``uprobe_refused``
       for the program. ``status`` lists the file at the path, when one
       is there, under ``BinariesCovered``.
   * - ``unplanned``
     - The upatch holds a link that the plan does not name, with the
       reason ``not in the plan``. The next pass removes it.

The rows come in the order of the plan, by program, path, build ID,
offset and cookie, then the links the plan does not name. A link has
one row, however many files of its build hold it. ``Uprobe links:``
with ``unavailable: <reason>`` stands in place of the table when the
links cannot be read, as for `Device links`_.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 18 12 12 58

   * - Option
     - Argument
     - Default
     - Description
   * - ``--json``
     - none
     - off
     - Print one JSON document: ``schema`` and ``upatch`` with ``name``,
       ``location`` and ``program_id`` (``null`` for a upatch that
       attaches nothing), ``loaded_at`` and ``age_sec`` (``null`` when
       unknown), ``payload_sha256``, ``missed_runs`` (the total, or
       ``null`` when no program counts them or they cannot be read),
       ``programs`` (one object per link, with its ``location``,
       ``program_id`` and ``missed_runs``), ``links`` (one object per
       row of `Device links`_, empty for a upatch without a device
       program, or ``null`` with the reason in ``links_error``, which
       is ``null`` otherwise), ``uprobe_links`` (one object per row of
       `Uprobe links`_, empty for a upatch without such a program, or
       ``null`` with ``links``), ``source``, whether or not ``--source``
       is given, and ``maps``, one object per map as
       ``upatch map --json`` prints it, with its entries, or with
       ``name``, ``type``, ``max_entries`` and ``error`` when the read
       fails.
   * - ``--show-full``
     - none
     - off
     - Read every entry of each map instead of the first 256.
   * - ``--source``
     - none
     - off
     - Print the source lines the kernel holds for the program.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The upatch was described. A map that cannot be read is reported in
       the output.
   * - 1
     - The upatch is not loaded (``upatch get: <name> is not loaded``),
       its pins or its program cannot be read (``upatch get: cannot read
       <name>: <error>``), or the JSON document could not be built.
   * - 2
     - A usage error: no name, a second name, an unknown option or one
       given twice, or an invalid name.

Examples
--------

Describe a loaded upatch:

.. code-block:: console

   target# shirudo upatch get shirudo-test-basic --source
   Name:                  shirudo-test-basic
   Location:              fentry/do_nanosleep
   Program ID:            72
   Loaded at:             2026-11-03T14:54:33Z
   Age:                   1s
   Payload sha256:        8aee7072a1a15e4dddc93ad6b253a0e2e70ad6cdf767442aa8a1c1997bc3069f
   Missed runs:           0

   Programs (1):
     LOCATION                  PROGRAM ID  MISSED
     fentry/do_nanosleep       72          0

   Maps (0):
     none

   Source:
     <checkout>/testing/fixtures/basic.bpf.c:
           9: int BPF_PROG(shirudo_test_basic)

``<checkout>`` is the path of the checkout on the operator host, where the
compiler saw the source.

Related
-------

- :doc:`upatch-list`
- :doc:`upatch-map`
- :doc:`upatch-info`
- :doc:`/upatches/test/debugging`

..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo upatch plan
===================

Run the attach script of a loaded upatch and print the plan it returns
for the node as it is, without applying it.

Runs on: target, as root with the runtime binary, in the initial
network namespace. Requires: the upatch is loaded and its sealed archive
has an attach script. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo upatch plan <name> [--record <path>] [--json]

Description
-----------

``plan`` looks the upatch ``<name>`` up in the records of this boot,
hashes its sealed archive, compares the result with the recorded
payload, and runs the attach script of that archive
(:doc:`/upatches/write/attach-scripts`). It prints the plan the script
returns: the links on devices and into files, the map entries, the maps
the plan owns and the policy labels.

The script runs as it does in a reconcile pass, with the ``reason``
``"event"``, the programs and the ``.rodata`` variables of the upatch,
and within the limits of every run. ``plan`` attaches and removes no
link, writes and deletes no map entry, labels no file and adds no event
to the register. It holds the register lock while the script runs, so a load,
an unload or a reconcile pass waits for it.

``plan`` prints what the script returns, not what the node holds.
``status`` and :doc:`upatch-get` compare the plan with the pinned links
and the maps, and ``status`` with the labels of the files as well.

With ``--record``, ``plan`` also writes an attach recording
(:doc:`/reference/formats/attach-recording`): each netlink dump the
script asked for, with what the kernel answered, and each path the
script asked the build ID of, with the answer. A file that ``plan``
creates has mode ``0600``, and one that exists is overwritten and keeps
its mode. The recording is written whenever the script ran, also when
the script then failed, so that what a failing run read can be seen.
A path in sealed state is refused.
A recording holds what the kernel said of the node's network devices,
their names and addresses among it, and the build IDs of the files the
script named, and no signature covers it.
:doc:`upatch-replay` runs the script of a ``.upatch`` file over it on
the operator host.

Output
------

The report starts with ``Name:`` and ``Payload sha256:``, the payload
digest of the archive the script came from. The sections follow, each
with the count of its rows and ``none`` when it has no row. ``Uprobe
links`` is printed only for a upatch with a uprobe or uretprobe program
that names no binary.

.. list-table::
   :header-rows: 1
   :widths: 22 20 58

   * - Section
     - Column
     - Value
   * - ``Device links``
     - ``PROGRAM``
     - The function name of the program the link attaches.
   * -
     - ``SECTION``
     - The section of that program, ``xdp.frags``, ``tcx/ingress`` or
       ``tcx/egress``.
   * -
     - ``IFINDEX``
     - The index of the device.
   * -
     - ``ON REFUSAL``
     - ``fail`` or ``skip``, what the plan asks for when the device
       refuses the program.
   * - ``Uprobe links``
     - ``PROGRAM``
     - The function name of the program the link attaches.
   * -
     - ``SECTION``
     - The section of that program, ``uprobe``, ``uretprobe`` or a
       ``.s`` form.
   * -
     - ``OFFSET``
     - The file offset of the probe in hex, as ``0x35920``.
   * -
     - ``COOKIE``
     - The cookie of the link in hex, ``0x0`` for a link without one.
   * -
     - ``ON REFUSAL``
     - ``fail`` or ``skip``, what the plan asks for when the path holds
       no file of the build.
   * -
     - ``BUILD ID``
     - The GNU build ID the file must have, all of it, in hex.
   * -
     - ``FILE``
     - The path of the file.
   * - ``Map entries``
     - ``MAP``
     - The map of the upatch the entry is for.
   * -
     - ``KEY``
     - The bytes of the key in hex, as the script gave them or as the
       type of the map encodes them. A row shows the first 32 bytes
       and ``..`` after them.
   * -
     - ``VALUE``
     - The bytes of the value, shown as the key is, ``none`` for a value
       without bytes.
   * - ``Owned maps``
     - none
     - The name of each map the plan owns, one a row.
   * - ``Policy labels``
     - ``PATH``
     - The path or the pattern of the files the label is for, as the
       script gave it.
   * -
     - ``BUILD ID``
     - The GNU build ID a file must have to get the bit, in lower-case
       hex, ``none`` for a label of whatever file the path names.
   * -
     - ``BIT``
     - The policy bit of the label in hex, as ``0x4``.

The links are in the order of the programs and then of the device
index, the links into files in the order of the programs and then of
the path, the build ID, the offset and the cookie, the map entries in
the order of the maps and then of the keys, which is the order a load
applies them in. The labels are in the order
of the paths, then of the build IDs, a label without one first, and
then of the bits.

JSON output
-----------

``--json`` prints one object.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60

   * - Key
     - Type
     - Value
   * - ``schema``
     - number
     - 1.
   * - ``name``
     - string
     - The upatch.
   * - ``payload_sha256``
     - string
     - The payload digest of the archive, 64 hex digits.
   * - ``links``
     - array
     - One object for each link: ``program``, ``section``, ``ifindex``
       as a number, and ``on_refusal``, ``"fail"`` or ``"skip"``.
   * - ``uprobe_links``
     - array
     - One object for each link into a file: ``program``, ``section``,
       ``file``, ``build_id`` as lower-case hex, ``offset`` and
       ``cookie`` as numbers, ``expect``, the bytes the link expects at
       its offset as lower-case hex or ``null`` for a link that names
       none, and ``on_refusal``. Empty for a upatch without such a
       program.
   * - ``map_entries``
     - array
     - One object for each entry: ``map``, and ``key`` and ``value`` as
       lower-case hex of all their bytes, ``""`` for none.
   * - ``owned_maps``
     - array
     - The name of each map the plan owns.
   * - ``policy_labels``
     - array
     - One object for each label: ``path``, ``build_id`` as lower-case
       hex of all its bytes, ``null`` for a label of whatever file the
       path names, and ``bit`` as a number, the value of the one bit.

A plan whose JSON form is larger than 8 MiB is not printed, and ``plan``
exits 1.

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
     - Print the plan as JSON.
   * - ``--record``
     - path
     - none
     - Write the dumps and the build IDs of the run to an attach
       recording.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 12 88

   * - Status
     - Meaning
   * - 0
     - The script returned a plan, and the recording was written when
       one was asked for.
   * - 1
     - The records of this boot do not hold the upatch, its archive is
       not what was loaded or has no attach script, the script failed,
       the command ran outside the initial network namespace, or the
       recording or the JSON could not be written.
   * - 2
     - A usage error or an invalid name.

See also
--------

- :doc:`/upatches/write/attach-scripts`
- :doc:`/reference/formats/attach-recording`
- :doc:`upatch-replay`
- :doc:`upatch-reconcile`
- :doc:`upatch-get`

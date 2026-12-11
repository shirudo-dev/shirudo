..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo upatch replay
=====================

Run the attach script of a ``.upatch`` file over an attach recording
and print the plan it returns for the devices of the node the recording
came from.

Runs on: operator host, through the ``shirudo-build`` helper. Requires:
a ``.upatch`` with an attach script and a recording that ``shirudo
upatch plan --record`` wrote. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo upatch replay <file.upatch> <recording> [--json]

Description
-----------

``replay`` reads the attach script from ``<file.upatch>`` and runs its
plan function as a reconcile pass on a target does, with the ``reason``
``"event"``, the programs and the ``.rodata`` variables of the upatch,
and within the limits of every run
(:doc:`/upatches/write/attach-scripts`). The script asks no kernel.
Each netlink dump it makes and each build ID it asks for is answered
from ``<recording>`` (:doc:`/reference/formats/attach-recording`), and
one the recording does not hold fails the script. ``replay`` opens no
netlink socket and no file the script names, loads nothing and needs no
privilege, so it runs on a machine without shirudo's kernel.

The use is a dry run of a rule: record once on a node, change the
script, build, and replay each build over the same recording until the
plan names the devices and the files it should.

``replay`` does not check the signature of the file and does not hash
its payload. A target runs a script only from data the kernel verified,
which is why this command is in the operator's helper and not in the
binary a target installs. The script runs in the Lua state a target
gives it, without file, process or library access. Replay a upatch you
built, or one whose signer you trust.

The plan is one for the answers in the recording. The node may have
changed since, and ``replay`` does not check the plan against the maps
of the upatch or the files it labels. The export function of a script
is not run.

Output
------

The report starts with ``Path:``, ``Name:``, ``Payload sha256:`` and
``Recording:``. The name and the payload digest are the ones the header
of the file gives, as ``upatch info`` prints them. The sections
``Links``, ``Map entries``, ``Owned maps`` and ``Policy labels``
follow, and ``Uprobe links`` after ``Links`` for a upatch with a uprobe
or uretprobe program that names no binary, with the columns
:doc:`upatch-plan` describes.

``--json`` prints one object with ``schema``, ``path``, ``name``,
``payload_sha256``, ``recording`` and the keys ``links``,
``uprobe_links``, ``map_entries``, ``owned_maps`` and ``policy_labels``
of :doc:`upatch-plan`.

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

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 12 88

   * - Status
     - Meaning
   * - 0
     - The script returned a plan.
   * - 1
     - A file cannot be read, the ``.upatch`` has no attach script, the
       recording is not one, or the script failed, a dump or a build ID
       the recording does not hold included.
   * - 2
     - A usage error.
   * - 127
     - The ``shirudo-build`` helper is missing or cannot be executed.

See also
--------

- :doc:`upatch-plan` for the command that writes a recording
- :doc:`/reference/formats/attach-recording`
- :doc:`/upatches/write/attach-scripts`
- :doc:`build`

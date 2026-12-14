..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo upatch load
===================

Load a signed ``.upatch`` into the target kernel: verify the signature, run
the loader, pin the resulting links and extend this boot's measurement
register.

Runs on: target, as root with the runtime binary. Requires: ``init``
completed this boot. Changes measured state: yes, one ``upatch_load``
event, and one ``link_refused`` event for each program and failure
category with which a device or a file refused a link of the plan.

Usage
-----

.. code-block:: none

   shirudo upatch load [--expect-chain <register>]
                       [--expect-version-id <version-id>]
                       [--report <path>] <file>

Every option with a value takes it after ``=`` or as the next argument.
``--help`` anywhere on the line prints the help. Progress and error
messages go to standard error, so with ``--report=-`` standard output
carries only the report.

Description
-----------

#. With ``--expect-version-id``, ``load`` compares the value with this
   binary's ``SHIRUDO_VERSION_ID`` and refuses on a difference
   (``version_mismatch``).
#. It copies the file to a private staging file and reads it once. Every
   later step uses that copy. It refuses an unsigned BPF object from
   ``shirudo build --bpf``, an unload directive and an unsafe name
   (``parser_rejected``).
#. Pre-flight: the kernel has the signed-loader interface
   (``kernel_abi_unsupported``), ``init`` froze a trust anchor this boot
   (``keyring_missing``), the ``.bpf`` keyring is the frozen one and the
   LSM link is pinned (``tampered``), and with ``--expect-chain`` the
   register holds that value (``tampered``, message ``chain_drift``, or
   ``tpm_error`` when the register cannot be read).
#. It refuses when the eventlog would exceed ``eventlog.max_bytes``
   (``eventlog_full``).
#. It takes the register lock, an ``flock`` on the root of the private
   bpffs, ``/run/shirudo/bpffs``, which it holds to the end, and undoes the pins and archives this boot's
   records do not cover: those of a load stopped before its extend, of
   an unload stopped after it, and an archive brought back after its
   unload, which ``status`` reports under ``UpatchesMeasured``. It takes
   only the records the register vouches for, which fold to the value
   the TPM reports, and refuses (``tampered``) when they do not, and
   (``tpm_error``) when it cannot read this boot's records or cannot
   undo one of them. It refuses (``upatches_full``) when 4096 upatches
   are loaded and the artifact names another. A upatch of the same name
   that is loaded, BPF or Java, is refused (``already_loaded``), a Java
   one also when its jar is missing or another, until its signed
   directive unloads it.
#. It parses the artifact: a LOAD artifact, a safe and signed name, a
   payload digest that matches the payload, valid attach metadata
   (``parser_rejected``). A upatch with an XDP or a tcx program, or with
   a ``uprobe`` or ``uretprobe`` program whose section names no binary,
   and no attach script is refused the same way. For a uprobe or a usdt
   program it checks each target binary against its recorded build ID
   (``target_verify`` phase).
#. It loads the loader with ``BPF_PROG_LOAD`` against the ``.bpf``
   keyring. The kernel checks the signature before the verifier runs
   (``signed_loader_load`` phase).
#. It runs the attach script of a upatch that has one, for the plan
   that says which device each XDP and tcx program goes on and which
   files each ``uprobe`` and ``uretprobe`` program without a binary goes
   into (``attach_plan`` phase). A script that fails refuses the load
   (``attach_script_failed``), and so do orders of its tcx programs
   that form a cycle with those of the loaded upatches
   (``tcx_order_cycle``).
#. It runs the loader, which loads the payload programs and maps
   (``payload_load`` phase). For usdt programs it then writes their
   signed argument specs into the spec map and freezes it.
#. It writes the map entries the plan names into the maps of the upatch
   (``attach_plan`` phase). A plan with an entry its map does not take,
   or that owns a map it cannot own, refuses the load
   (``attach_script_failed``), with nothing attached or pinned yet.
#. It attaches every program and pins the links under
   ``/run/shirudo/bpffs/upatches/<name>/``, where a dot in the name becomes
   ``~d``, with the payload digest in the directory's
   ``security.bpf.shirudo.payload`` extended attribute and, for a
   uprobe, the file each program probes in
   ``security.bpf.shirudo.probed`` and the signed path of the first
   ``uprobe`` or ``uretprobe`` program in
   ``security.bpf.shirudo.uprobe`` (``link_create`` phase). A link of
   the plan into a file is attached when the file at its path has the
   build ID the link names. Where it has not, a link whose
   ``on_refusal`` is ``"skip"`` is left out, and any other link fails
   the load (``attach_target_missing``, ``binary_mismatch``;
   :doc:`/upatches/write/attach-kinds`). A file of that build can
   still refuse the link, with other bytes at the offset than the link
   expects, an offset the kernel takes no probe at, or as a file on
   overlayfs. A ``"skip"`` link
   is then left out with a warning in the journal, and any other link
   fails the load (``uprobe_site_mismatch``, ``uprobe_refused``,
   ``attach_target_overlay``). After the
   device links of a plan it runs the attach script a second time,
   removes each device link the second plan does not name, or that
   reads as on the same device as another link of its program, and writes
   the map entries of the second plan, as another device can have the
   index of a link or of a key by the time the link is made; a script
   that fails then, or a map that does not take an entry, undoes the
   load (``attach_plan`` phase, ``attach_script_failed``).
#. It copies the artifact to ``/var/lib/shirudo/upatches/<name>.upatch``,
   the archive that ``init`` restores at boot (``persist`` phase).
#. It extends the register with the ``upatch_load`` event for the name and
   payload digest, and appends the event to the eventlog (``tpm_extend``
   phase).
#. It records each link of the plan that a device or a file of the
   link's build refused, whatever the link's ``on_refusal``: one
   ``link_refused`` event and eventlog record for each program and
   failure category, with the first device or file that refused
   (:doc:`/reference/eventlog`). A load counts these
   records with its own before it writes its archive: when
   ``eventlog.max_bytes`` leaves no room for all of them, it is undone
   and fails with ``eventlog_full`` (``tpm_extend`` phase), as a
   refusal without a record is one no verifier sees. A load that the
   refusal failed records it after it removed its pins, as far as the
   eventlog has room, and the journal has the rest. A record that
   cannot be written after the load's own is an error in the journal
   and leaves the result of the load as it is.
#. For a upatch with a tcx program, it creates again each tcx link of a
   loaded upatch that the load left out of place in its chain, which the
   journal says for each link. The device runs without that program in
   between (:doc:`/upatches/write/attach-kinds`). A link it cannot move
   is a warning in the journal and leaves the result of the load as it
   is.

A Java upatch (see :doc:`/upatches/write/java-agents`) takes these steps
in place of loading, running and attaching a loader: ``load`` checks its
signature over the signed data against the certificates of the
runtime that the ``.bpf`` keyring holds (``java_verify`` phase,
``signature_rejected``), and its signed name, type and payload digest
(``parser_rejected``), then writes its jar
to ``/run/shirudo-java/<name>.jar`` (``java_install`` phase). It
archives and extends as above, with the ``java_load`` event, then
rewrites ``/run/environment.d/shirudo.conf``. A failure to write that
file is a warning: the upatch is loaded and measured.

When the copy to the archive or the register extend fails, ``load``
removes the pins or the jar and the archive again, so that no upatch runs
unmeasured. When the extend succeeded and only the eventlog append failed,
the upatch stays loaded and the report says ``tpm_error``. A ``load``
stopped between its pins and its extend leaves the pins: ``status``
reports them as ``tampered`` and the next ``load`` or ``unload`` undoes
them before it acts.

``bpm`` skips step 3 when it loads the upatches of a package. The
kernel signature check and the LSM still apply.

For XDP and tcx, the plan of the attach script names the devices of the
initial network namespace each program goes on, so each program can
produce several ``link_<n>`` pins. A tcx link goes into the chain of its
device at the place the name of its upatch gives it. A device that refuses the program fails the
load, which undoes all links it created, unless the link's
``on_refusal`` is ``"skip"``: the load then goes on without that
device. A upatch whose plan names no device yet still loads, and
:doc:`/reference/cli/upatch-reconcile` attaches it when a plan names
one. :doc:`/upatches/write/attach-kinds` lists the refusals and
:doc:`/upatches/write/attach-scripts` says how to write the script.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 24 20 10 46

   * - Option
     - Argument
     - Default
     - Description
   * - ``--expect-chain``
     - ``<register>``, 64 hex characters
     - none
     - Refuse unless the register holds this value before the load, for
       example ``Register at boot:`` from :doc:`attest-predict`.
   * - ``--expect-version-id``
     - ``<version-id>``
     - none
     - Refuse unless this binary's ``SHIRUDO_VERSION_ID`` equals the
       value (string comparison).
   * - ``--report``
     - ``<path>`` or ``-``
     - none
     - Write the JSON report to ``<path>`` (mode 0644), or to standard
       output with ``-``. A path in sealed state is refused.

.. _upatch-report:

Report
------

``--report`` writes one JSON object, also when the command fails:

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Key
     - Value
   * - ``schema``
     - ``1``
   * - ``result``
     - ``ok`` or ``failed``
   * - ``op``
     - ``upatch_load``, ``upatch_unload`` or ``upatch_reconcile``
   * - ``phase``
     - ``pre_flight``, ``parse``, ``target_verify``,
       ``signed_loader_load``, ``java_verify``, ``java_install``,
       ``attach_plan``, ``payload_load``, ``link_create``, ``pin``,
       ``persist``, ``tpm_extend`` or ``done``
   * - ``errno``, ``errno_name``
     - the error number and its name, or ``null``
   * - ``category``
     - the failure category, ``ok`` on success
   * - ``message``
     - a short description
   * - ``verifier_log``
     - the kernel verifier's log, when it gave one
   * - ``loader_return``
     - the loader's return value
   * - ``upatch``
     - ``path``, ``name`` and ``payload_sha256`` of the artifact
   * - ``kernel``
     - ``release``, the running kernel
   * - ``tpm``
     - ``nv_index`` and ``chain_after``, the register after the last
       event of the command, on success, ``null`` otherwise: a load that
       failed reports ``null`` also when it recorded a refused link

Exit status and failure categories
----------------------------------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The upatch is loaded and measured.
   * - 1
     - Refused or failed. The report and the message name the category.
   * - 2
     - A usage error: an unknown option or one given twice, a value
       missing or empty, a second file, no file, or an
       ``--expect-chain`` that is not 64 hexadecimal characters.

``load`` reports these categories: ``version_mismatch``,
``kernel_abi_unsupported``, ``keyring_missing``, ``tampered``,
``eventlog_full``, ``upatches_full``, ``already_loaded``,
``parser_rejected``,
``signature_rejected``, ``signature_unsupported``, ``lsm_denied``,
``verifier_rejected``, ``attach_target_missing``, ``binary_mismatch``,
``attach_target_overlay``, ``attach_scope_mismatch``,
``attach_script_failed``, ``tcx_order_cycle``,
``xdp_native_unsupported``, ``xdp_multibuf_unsupported``,
``xdp_driver_refused``, ``xdp_device_occupied``, ``tcx_chain_full``,
``tpm_error`` and ``unknown``.
:doc:`/reference/failure-categories` gives the cause and the action for
each. Handle ``tampered`` as an incident
(:doc:`/operate/troubleshoot/incident-tampered`).

Files and environment
---------------------

- Reads the artifact, ``/var/lib/shirudo/eventlog`` and
  ``eventlog.max_bytes``
- Writes ``/run/shirudo/bpffs/upatches/<name>/``,
  ``/var/lib/shirudo/upatches/<name>.upatch``, the eventlog and the
  register

Examples
--------

Load an artifact and print the report:

.. code-block:: console

   target# shirudo upatch load --report=- shirudo-test-basic.upatch
   upatch load: signed loader accepted, keyring 272801410, 124 instructions
   upatch load: loader ran, 0 maps and 1 program
   upatch load: program 0 (fentry) pinned at /run/shirudo/bpffs/upatches/shirudo-test-basic/link
   upatch load: shirudo-test-basic loaded, 1 program, keyring 272801410
   upatch load: shirudo-test-basic measured, register 7f63313a31ac8ddd3a6a16fce2038322c9c782d5787155d2dc18dfa582dff548

Load only when the register holds the value you predicted:

.. code-block:: console

   target# shirudo upatch load --expect-chain <register> fix.upatch

``<register>`` is the ``Register at boot:`` or ``Register after events:``
line of :doc:`attest-predict` for the state you expect. When the register
differs, ``load`` refuses before it touches the kernel:

.. code-block:: none

   upatch load: pre-flight refused (category: tampered, message: chain_drift): live register c50b22ac27c5bb6a90ee5ff9b440fbbd5bb60b84a2aa7b395daec3f330886fcd is not the expected one

A register that differs from your prediction is an incident
(:doc:`/operate/troubleshoot/incident-tampered`): do not repeat the
command with the live value.

A refusal for an artifact signed by a key the target does not trust:

.. code-block:: console

   target# shirudo upatch load --report=- shirudo-test-foreign.upatch
   upatch: BPF_PROG_LOAD of the signed loader failed: Required key not available
   upatch: verifier log of the signed loader:
   signature verification failed: -126

The report of that refusal names ``"phase":"signed_loader_load"``,
``"errno_name":"ENOKEY"`` and ``"category":"keyring_missing"``.

Related
-------

- :doc:`upatch-unload`
- :doc:`build`
- :doc:`attest-predict`
- :doc:`/reference/failure-categories`
- :doc:`/internals/signed-loader`
- :doc:`/upatches/test/debugging`

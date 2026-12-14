..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo status
==============

Report the local readiness and state of this host, and optionally send the
keepalive, the status record the TPM quotes, as an OTLP log, or print
its body.

Runs on: any host, and on a target as root with the runtime binary. It is the
only command that runs while a config activation is pending or cannot be
verified. Requires: nothing. It runs before ``init`` too. Changes measured
state: no.

Usage
-----

.. code-block:: none

   shirudo status [--json | --otel | --keepalive] [--check]
                  [--show-full] [--include-system] [--include-eventlog]

Description
-----------

``status`` reads the state of the host without changing it and prints a
report. The roles come from what is present:

- target: the certificate (:doc:`init` lists its path), the pinned LSM
  link ``/run/shirudo/bpffs/lsm_link`` or the ``.bpf`` keyring that
  ``init`` froze
- operator: ``/var/lib/shirudo/keys/signing_key.pem``

The report shows eight conditions, each ``OK``, ``WARN`` or ``ALERT``:
``LsmAttached``, ``KeyringSealed``, ``ChainIntact``,
``UpatchesMeasured``, ``TpmMeasured``, ``ConfigActive``, ``XdpCovered``
and ``BinariesCovered``. The verdict is the first that applies of
``tampered``, ``lsm-off``, ``init-pending``, ``reboot-pending``,
``degraded`` and ``ok``, and its reason the first cause that applies:
:ref:`status-json-verdicts` lists them with the condition each raises.

The human report follows the verdict with the conditions, the tamper
and integrity counters that moved this boot and the loaded upatches. Three sections
are folded unless ``--show-full`` asks for them: the ``.bpf`` and
``.dm-verity`` keyrings with the certificates each should hold and the
key that holds each one, the TPM measurement state and the assets under
``/var/lib/shirudo``. On a target the keyrings unfold when
``KeyringSealed`` is not ``OK``, and the TPM measurement when
``ChainIntact`` or ``TpmMeasured`` is not. The last line names the
sections that stayed folded. :doc:`/operate/run/read-status` explains
each field and :doc:`/reference/formats/status-json` the JSON document.

With ``--otel``, ``status`` sends the keepalive, only when an endpoint
is configured: ``map_export.otel_endpoint``, else
``OTEL_EXPORTER_OTLP_LOGS_ENDPOINT``, else
``OTEL_EXPORTER_OTLP_ENDPOINT``. It builds the keepalive body described
below, has the TPM's attestation key quote the SHA-256 of the body, and
sends one OTLP log record named ``shirudo.keepalive`` with the body as a
string and the quote as its one attribute, ``shirudo.quote``
(:doc:`/reference/formats/keepalive`). The attestation key is the one
:doc:`attest` uses, created for the quote and flushed after it. When no
TPM answers or the quote fails, ``status`` sends nothing, says why on
standard error and exits 1: a keepalive without a quote is worth nothing
to the backend. Without an endpoint it sends nothing, quotes nothing and
says nothing, except while a config activation is pending or
unverifiable, when it prints a warning. ``--otel`` alone prints nothing
on standard output. Add ``--json`` to print the JSON report too; it is
the full document, not the keepalive body, and ``--include-system`` and
``--include-eventlog`` change only it.

With ``--keepalive``, ``status`` prints the keepalive body, the compact
status record a node's TPM quotes, as one line on standard output. It
neither quotes nor sends it and needs no TPM, so an operator can see
what a node reports. Its keys, their order and their encoding are in
:ref:`keepalive-body-format`.

``status`` holds the config operation lock for its whole run, as every
target command does, a ``bpm tree sync`` included. It therefore never
reads a tree a sync is changing: while one runs, ``status`` waits up to
30 seconds for the lock and then fails, and no body is printed or
sent. A sync writes ``pending.json`` before it loads or unloads anything
and removes it only after ``state.json`` has the new ``last_seq``, so
``tree_op_pending`` says a sync stopped in the middle of an operation
and the next sync completes it, or removes it once a sync has passed
it. ``status`` still reads ``state.json``,
looks for ``pending.json``, reads the outcomes up to that ``last_seq``
and the loaded upatches, then looks for ``pending.json`` and reads
``state.json`` again, and starts over when the second ``state.json``
differs from the first, three times in all, printing the last read with
``snapshot_unsettled`` set; under the lock that happens only if
something writes the tree without it. With both flags clear the tree
keys and the loaded set describe one point. The two flags say the node
is busy, not that it is unhealthy.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 26 14 12 48

   * - Option
     - Argument
     - Default
     - Description
   * - ``--json``
     - none
     - off
     - Print the report as one JSON document.
   * - ``--otel``
     - none
     - off
     - Quote the keepalive body with the TPM and send it as an OTLP log
       record.
   * - ``--keepalive``
     - none
     - off
     - Print the keepalive body without quoting or sending it. Not with
       ``--json`` or ``--otel``.
   * - ``--include-system``
     - none
     - off
     - Add the system section: operating system, kernel release, version
       and build ID, architecture, CPUs, memory, disk, uptime, machine ID
       and boot ID. The JSON ``system`` object carries the host name too.
   * - ``--include-eventlog``
     - none
     - off
     - Add the eventlog records, all boots.
   * - ``--check``
     - none
     - off
     - Exit 1 when the verdict is ``tampered``.
   * - ``--show-full``
     - none
     - off
     - Print the folded sections, the keyrings, the TPM measurement and
       the assets, whatever their conditions say, and turn on
       ``--include-system`` and ``--include-eventlog``.

Exit status
-----------

``status`` exits with 0 whatever the verdict, ``tampered`` included,
unless ``--check`` is given, which exits 1 for ``tampered``. Monitoring
reads ``.status`` and the conditions from the JSON document.

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The report was produced.
   * - 1
     - With ``--check``: the verdict is ``tampered``. With ``--otel``:
       the configuration cannot be loaded, the body cannot be built, no
       TPM answered, the quote failed or the OTLP request failed.
       With ``--json``: the document does not fit the output buffer.
       With ``--keepalive``: the body cannot be built. Also an allocation
       failure.
   * - 2
     - A usage error: an unknown option, an option given twice or an
       argument, ``--keepalive`` with ``--json`` or ``--otel``. Or, with
       ``--otel``, an invalid ``map_export`` configuration.

Files and environment
---------------------

- Reads ``/run/shirudo/bpffs`` (pins, identity, tamper and integrity
  counters), the
  ``.bpf`` and ``.dm-verity`` keyrings, the TPM register,
  ``/var/lib/shirudo/eventlog``, ``/var/lib/shirudo/keys``, the config
  certificate the runtime image's bootstrap names and the config
  activation records
- With ``--keepalive`` or ``--otel``: ``state.json``, ``pending.json``, ``outcomes``,
  ``tree-eventlog`` and ``status/`` under
  ``/var/lib/shirudo/bpm/upatch-tree``, ``/etc/os-release`` (else
  ``/usr/lib/os-release``), ``/proc/cmdline`` and
  ``/proc/sys/kernel/random/boot_id``
- With ``--otel``: the TPM, ``map_export.*`` and the
  ``OTEL_EXPORTER_OTLP_*`` variables (see :doc:`/reference/environment`).
  ``shirudo-keepalive.service`` reads them from
  ``/etc/shirudo/map-export.env``

Examples
--------

Show the state of a target:

.. code-block:: console

   target# shirudo status
   Host:                  docs
   Roles:                 target
   Status:                ok
   Version ID:            63e9e2307180cdc1cf8995f4a0a725dc1fba3d94b2294e1e972e1a7de45e342c

   Conditions:
     TYPE               STATUS  DETAIL
     LsmAttached        OK      lsm/bpf link present and pinned
     KeyringSealed      OK      bpf serial 4288222, dm-verity serial 44146502, pins match
     ChainIntact        OK      live register equals the eventlog replay
     UpatchesMeasured   OK      every pinned or archived upatch is in this boot's records
     TpmMeasured        OK      NV index 0x01818E00 readable
     ConfigActive       OK      config 30c34af1c7e9.. is active
     XdpCovered         OK      every device an XDP upatch selects runs it
     BinariesCovered    OK      every labeled or probed file has its label or its probes

   Tamper attempts (this boot):
     LoadNotLoader            21  program load that is not a signed loader
     MapCreate                 1  map creation by another executable
     BpfCommand               10  detach, update, delete or unclassified bpf() command

   Integrity attempts (this boot):
     none

   Loaded upatches (1):
     NAME                      LOCATION                       MAPS  MISSED  STATUS                        AGE
     shirudo-test-basic        fentry/do_nanosleep               0       0  success                       1s

   Folded: keyrings, TPM measurement, assets (--show-full)

Show the folded sections too. ``--show-full`` adds the eventlog and the
system as well:

.. code-block:: console

   target# shirudo status --show-full
   Host:                  docs
   Roles:                 target
   Status:                ok
   Version ID:            63e9e2307180cdc1cf8995f4a0a725dc1fba3d94b2294e1e972e1a7de45e342c

   Conditions:
     TYPE               STATUS  DETAIL
     LsmAttached        OK      lsm/bpf link present and pinned
     KeyringSealed      OK      bpf serial 4288222, dm-verity serial 44146502, pins match
     ChainIntact        OK      live register equals the eventlog replay
     UpatchesMeasured   OK      every pinned or archived upatch is in this boot's records
     TpmMeasured        OK      NV index 0x01818E00 readable
     ConfigActive       OK      config 30c34af1c7e9.. is active
     XdpCovered         OK      every device an XDP upatch selects runs it
     BinariesCovered    OK      every labeled or probed file has its label or its probes

   Tamper attempts (this boot):
     LoadNotLoader            21  program load that is not a signed loader
     MapCreate                 1  map creation by another executable
     BpfCommand               10  detach, update, delete or unclassified bpf() command

   Integrity attempts (this boot):
     none

   Loaded upatches (1):
     NAME                      LOCATION                       MAPS  MISSED  STATUS                        AGE
     shirudo-test-basic        fentry/do_nanosleep               0       0  success                       2s

   Keyring (.bpf):
     Serial:                4288222
     Frozen serial:         4288222  (matches)
     Certificates:          2 trusted, 0 revoked, 0 unvouched, 2 in the bpf keyring
       edf4a7c7313fde2c9f42602bd848e1c99a841ec394ee6eec95e93c862bd0caae  (primary)
         CN=shirudo, ML-DSA-87, issued 2026-12-11
         key 1050454528  shirudo: 6c1bbf5b18acb3a6a3e28e8e7c3cb1e2b1ec8fce  (frozen)
       44f9d60ffd4953b3a2a5dbf9992a5add834a64b9a527215d2df777ab3159c3f3
         CN=shirudo, ML-DSA-87, issued 2026-12-11
         key 325323650  shirudo: bf8e72dc75da82c1b55947a913ae5278dc40bbb8  (frozen)

   Keyring (.dm-verity):
     Serial:                44146502
     Frozen serial:         44146502  (matches)
     Certificates:          2 trusted, 2 in the dm-verity keyring
       4363b630700720b486355fe5bae4439c5fba0ba0ff5b75b05cd8d3240e90d6ef  (config)
         CN=shirudo, ML-DSA-87, issued 2026-12-11
         key 24330357  shirudo: 5a3afc2468245e8067074f3652679393c5bed161  (frozen)
       b82ff5e2f615ab64f91270e933686b0b3f2d1575f66a663c3ec97c93f59431ed  (config)
         CN=shirudo, ML-DSA-87, issued 2026-12-11
         key 794976007  shirudo: 6fe1a0b1883d10ee720296a7bd95b521b0fff1a5  (frozen)

   TPM measurement:
     TPM:                   reachable (device:/dev/tpmrm0)
     NV index:              0x01818E00 (anchored in PCR 9)
     Chain:                 b9a64c1536a7a6fe3de9e245d0637aacccf1efbb0eea5b1b8ded063e98d6ad51
     Register name:         000b29ae68257aa6e7effed9c5e16e975364f28412310086806090eeb9c9935d7da7
     Anchored:              yes, name on record
     PCR before init:       0000000000000000000000000000000000000000000000000000000000000000
     Phase at init:         0000000000000000000000000000000000000000000000000000000000000000 (PCR 11)
     Bound in:              initrd
     Chain vs eventlog:     matches
     Eventlog:              /var/lib/shirudo/eventlog  (2 entries, 2324 bytes)

   Eventlog:
     TIME                 TYPE          DIGEST        DETAIL
     2026-12-11T10:07:09Z init          01ce21da3a29  set_digest=e3b0c44298fc..
     2026-12-11T10:08:04Z upatch_load   e318631b0aa5  shirudo-test-basic payload=e58d3918ca67..

   Assets (/var/lib/shirudo):
     keys/cert.der          present
     keys/signing_key.pem   absent
     eventlog               present (2324 bytes)
     upatches/              1 archived
     bpffs/                 mounted

   System:
     OS:                    Ubuntu 26.04.1 LTS
     Kernel:                7.4-shirudo-ci-20261123
     Kernel version:        #202611231625.g2bf3351c5f89 SMP PREEMPT Sat, 21 Nov 2026 23:32:3
     Kernel build ID:       b411a49a038d5d4f0857d14e72c4ee67101c23c5
     Architecture:          x86_64
     CPUs:                  2
     Memory:                253M/3.85G
     Disk:                  2.24G/6.61G
     Uptime:                0d 0h 1m
     Machine ID:            991016883828272e86bcaaaf1c25b474
     Boot ID:               c90a01e2-cb68-4f1e-8ff7-5d4d536338e3

Read the verdict in a script:

.. code-block:: console

   target# shirudo status --json | jq -r .status
   ok

Print the keepalive body of the same target, which follows no tree:

.. code-block:: console

   target# shirudo status --keepalive
   {"schema":"shirudo.keepalive/1","boot_id":"c90a01e2-cb68-4f1e-8ff7-5d4d536338e3","version_id":"63e9e2307180cdc1cf8995f4a0a725dc1fba3d94b2294e1e972e1a7de45e342c","config_root":"30c34af1c7e9b8d451b5937ad278edc9afd7633e2224566a50ba859f915aefa8","kernel_release":"7.4-shirudo-ci-20261123","image_id":"test-vm","image_version":"20ca4aaf2e1b","image_root":null,"verdict":"ok","cond":21845,"flags":0,"tamper":[21,0,0,0,0,1,0,0,0,0,0,10,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"integrity":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"tree_id":null,"generation":null,"base_seq":null,"last_seq":null,"base_root":null,"projection_root":null,"mask":null,"set_sha256":"e464f91ada7cce247eba6d4e32b657ac4c4619c456bef78fa3b37ecc475acf4e","count":1,"not_ok":0}

Add this boot's eventlog to the report:

.. code-block:: console

   target# shirudo status --include-eventlog

The eventlog section of that report:

.. code-block:: none

   Eventlog:
     TIME                 TYPE          DIGEST        DETAIL
     2026-12-11T10:07:09Z init          01ce21da3a29  set_digest=e3b0c44298fc..
     2026-12-11T10:08:04Z upatch_load   e318631b0aa5  shirudo-test-basic payload=e58d3918ca67..
     2026-12-11T10:08:33Z upatch_unload 0c4aa8c914e9  shirudo-test-basic payload=e58d3918ca67..

Related
-------

- :doc:`/operate/run/read-status`
- :doc:`/reference/formats/status-json`
- :doc:`/security/tamper-counters`
- :doc:`/operate/troubleshoot/incident-tampered`
- :doc:`/operate/run/telemetry`

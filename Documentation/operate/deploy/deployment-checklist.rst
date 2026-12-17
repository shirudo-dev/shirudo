..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Deployment checklist
====================

Everything a production target needs, in the order you set it up, and
what a change takes on each target of a fleet. Each item names the page
that does it.

Plan
----

.. list-table::
   :header-rows: 1
   :widths: 6 54 40

   * - #
     - Item
     - Page
   * - 1
     - Hardware with a TPM 2.0, a kernel with the signed BPF loader
       interface, the BPF LSM and the dm-verity keyring, and systemd and
       dracut in the initrd.
     - :doc:`/operate/plan/system-requirements`
   * - 2
     - Kernel configuration and command line chosen from the hardening
       checklist, including the PCR for config measurements.
     - :doc:`/operate/plan/hardening`
   * - 3
     - Operator host with the operator package, ``veritysetup`` and
       ``mkfs.ext4``. It never runs as a target.
     - :doc:`/operate/plan/system-requirements`
   * - 4
     - BPF signing key and config signing key created, with their
       custody decided.
     - :doc:`/operate/maintain/keys`

Build on the operator host
--------------------------

.. list-table::
   :header-rows: 1
   :widths: 6 54 40

   * - #
     - Item
     - Page
   * - 5
     - Initial config image built and signed. Its
       ``etc/shirudo/shirudo.conf`` holds only ``eventlog.max_bytes``,
       ``map_export.*``, ``enroll.*`` and ``tenant.*`` keys.
     - :doc:`/operate/deploy/boot-integration`
   * - 6
     - Repository definitions, the upatch tree subscription and node
       labels placed in the config image.
     - :doc:`/operate/run/deliver-packages`
   * - 7
     - Collector endpoint in the config image's ``map_export.*`` keys.
     - :doc:`/operate/run/telemetry`
   * - 8
     - Runtime bootstrap file written with ``config.image``,
       ``config.verification_key``, ``config.pcr`` and ``tpm.tcti``.
     - :doc:`/operate/deploy/boot-integration`
   * - 9
     - Runtime image built with the static target binary, the BPF
       certificate and the config certificate. Its root hash and the
       ``shirudo.service`` drop-in kept.
     - :doc:`/operate/deploy/boot-integration`
   * - 10
     - Version ID of the target binary recorded.
     - :doc:`/operate/maintain/upgrade`
   * - 11
     - UKI bootstrap file written with ``runtime.image`` and
       ``runtime.root_hash``.
     - :doc:`/operate/deploy/boot-integration`

Prepare the target
------------------

.. list-table::
   :header-rows: 1
   :widths: 6 54 40

   * - #
     - Item
     - Page
   * - 12
     - Kernel, target package and dracut installed.
     - :doc:`/operate/deploy/production-kernel`,
       :doc:`/operate/deploy/boot-integration`
   * - 13
     - Runtime and config images placed in ``/var/lib/shirudo/images``
       before the first boot with enforcement.
     - :doc:`/operate/deploy/boot-integration`
   * - 14
     - No drop-in or override starts a shirudo binary outside the
       runtime image.
     - :ref:`unit-drop-ins`
   * - 15
     - The config image's ``map-export.env`` and the host's
       ``/etc/shirudo/bpm/environment`` reviewed.
     - :doc:`/operate/plan/hardening`
   * - 16
     - Initrd generated with ``shirudo-gen-initrd --bootstrap-conf`` and
       passed ``shirudo-gen-initrd --check``.
     - :doc:`/operate/deploy/boot-integration`
   * - 17
     - UKI built with ``bpf.keyring_unsealed=1`` and
       ``dm_verity.keyring_unsealed=1`` on its command line, signed for
       Secure Boot with a certificate in the firmware's ``db`` or shim's
       MOK list, and installed as the default entry.
     - :doc:`/operate/deploy/boot-integration`

Boot and enroll
---------------

.. list-table::
   :header-rows: 1
   :widths: 6 54 40

   * - #
     - Item
     - Page
   * - 18
     - First boot completed: ``status`` reports ``ok``, ``status
       --show-full`` shows ``Bound in: initrd``, and ``image status``
       reports ``Activation pending: no``.
     - :doc:`/operate/deploy/initialize`
   * - 19
     - Attestation key name recorded and the target's endorsement key
       checked with a credential challenge.
     - :doc:`/operate/run/attest`
   * - 20
     - Expected PCR 9 and PCR 11 values at binding, the expected register
       and the approved config root recorded for the verifier.
     - :doc:`/operate/run/attest`
   * - 21
     - First packages installed and their delivery through the timers
       observed.
     - :doc:`/operate/run/deliver-packages`

Run
---

.. list-table::
   :header-rows: 1
   :widths: 6 54 40

   * - #
     - Item
     - Page
   * - 22
     - Alerts on the ``status`` field of ``status --json``, on tamper
       counters and on a missing keepalive, not on the exit status.
     - :doc:`/operate/run/read-status`, :doc:`/operate/run/telemetry`
   * - 23
     - Attestation scheduled with a fresh nonce and the verifier's
       required flags.
     - :doc:`/operate/run/attest`
   * - 24
     - Backup of ``/var/lib/shirudo`` and of the operator's build inputs.
     - :doc:`/operate/maintain/backup-recovery`
   * - 25
     - Incident procedure for a ``tampered`` target agreed with the
       security team.
     - :doc:`/operate/troubleshoot/incident-tampered`
   * - 26
     - Upgrade procedure for shirudo and the kernel tried on a canary
       target, with the previous UKI kept as a boot entry.
     - :doc:`/operate/maintain/upgrade`

.. _fleet-rollout:

Roll out to a fleet
-------------------

shirudo keeps no list of targets and has no channel that reaches a
target. A new version of an installed package and a tree operation reach
targets through the targets' timers. Every other change takes a step on
each target, which your automation runs as root with the runtime image's
binary, ``/run/shirudo/runtime/usr/bin/shirudo``
(:ref:`runtime-invocation`). :doc:`/concepts/operator-and-target` shows
the hosts and services a deployment has.

.. list-table::
   :header-rows: 1
   :widths: 30 40 30

   * - Change
     - Step on each target
     - Page
   * - A new version of a package, pushed to its index
     - None. ``shirudo-bpm-repo-update.timer`` installs it about a
       minute later on each target that has the package installed.
     - :doc:`/operate/run/deliver-packages`
   * - A package new to a target, or one to remove
     - ``shirudo bpm install`` or ``shirudo bpm uninstall``. Removing a
       package from its index does not uninstall it.
     - :doc:`/operate/run/deliver-packages`
   * - Operations appended to a upatch tree
     - None. ``shirudo-bpm-tree-sync.timer`` applies them within a
       minute on each target that follows the tree.
     - :doc:`/operate/run/deliver-packages`
   * - A move to another tree, which a tree service names
     - None. The tree sync timer asks the service every minute, and
       moves the target when the tree the service names accepts the
       tree the target follows.
     - :doc:`/operate/run/services`
   * - A config image: repositories, the tree subscription, node labels,
       export and enrollment settings, the tenant token, revocations
     - ``shirudo image update <prefix>``, with the four files copied to
       the target or served under an ``https://`` prefix.
     - :ref:`deliver-packages-config-update`
   * - A config image that adds a vouched BPF signer
     - ``shirudo image stage <prefix>``, then a reboot.
     - :doc:`/operate/maintain/keys`
   * - Registry credentials or the registry's CA certificate
     - A new ``/etc/shirudo/bpm/environment``, or a new auth file or
       CA file that it names. It is a host file outside the config
       image.
     - :doc:`/reference/environment`
   * - A shirudo build
     - The runtime image copied, the target package installed, the
       initrd generated and the UKI installed, then a reboot.
     - :doc:`/operate/maintain/upgrade`
   * - A kernel
     - The upatches that do not load on it removed, the kernel package
       installed, the initrd generated and the UKI installed, then a
       reboot.
     - :doc:`/operate/maintain/upgrade`
   * - A config signing key
     - A runtime image with both config certificates and a reboot, the
       config signed by the new key activated, then a runtime image with
       the new certificate alone and a reboot.
     - :doc:`/operate/maintain/keys`

Order the steps so that no target meets an artifact it cannot verify
yet, and none loses a upatch before its replacement exists:

- Enroll a BPF signer, which takes a reboot, before you sign a upatch or
  a tree publication with it. A live ``image update`` refuses a config
  whose signer the ``.bpf`` keyring does not hold yet.
- Replace the upatches a key signed before you activate a config that
  revokes the key. The activation unloads them.
- Publish the tree a tree service is to name with ``--accept-from``
  the tree the targets follow, and load it into the backend with
  ``tree-ingest``, before the service names it.
- Add a new tenant token to the services before the config that
  carries it reaches a target, and remove the old token once every
  target runs that config.
- Build the runtime image and the initrd from the same shirudo build.
- Try a new kernel on a canary target, and remove the upatches that do
  not load on it before the other targets reboot into it.
- Activate a config signed by a new config key only on targets whose
  runtime image lists both certificates, and boot a runtime image with
  the new certificate alone only after every target runs such a config.
- Give your verifiers the new expected values before you verify: the
  config root after an activation, the register after loads, unloads,
  revocations and tree operations, and the PCR 9 and PCR 11 values after
  a new UKI.

Your automation has to handle what a target does during a rollout:

- ``image update`` exits 0 when it succeeds and 1 when it refuses or
  fails, and prints no line that confirms a success. Check the exit
  status of each step.
- Every target command holds the config operation lock for its whole
  run and waits at most 30 seconds for it. A step that runs during a
  long tree sync or package download fails with a message that names the
  lock. Run it again once the timer's command has ended
  (:doc:`/operate/troubleshoot/troubleshooting`).
- An ``image update`` that stops after it saved the pending selection
  leaves the target refusing every command but ``status`` and ``image
  status`` until a reboot, and shirudo never reboots a target
  (:doc:`/operate/maintain/backup-recovery`).
- A config image holds the tenant token, so copy or serve it to the
  targets of its tenant alone.
- The operator host keeps no record of what each target runs. Keep the
  config root, the version ID and the UKI of each target where your
  verifiers read them.
- A target that is off or unreachable during the rollout keeps its
  config, runtime image and kernel until the step runs on it.

Check each target afterwards:

.. list-table::
   :header-rows: 1
   :widths: 30 40 30

   * - After
     - Check
     - Page
   * - Every change
     - ``shirudo status`` reports ``ok``.
     - :doc:`/operate/run/read-status`
   * - A package
     - ``shirudo bpm list`` shows the version.
     - :doc:`/operate/run/deliver-packages`
   * - A tree change
     - In ``shirudo status --json``, ``upatch_tree.tree_id`` names the
       tree and ``upatch_tree.leaving`` is ``null``.
     - :doc:`/operate/run/deliver-packages`
   * - A config image
     - ``shirudo image status`` prints the root hash that ``image
       verify`` printed for the bundle, ``Activation pending: no`` and
       ``Consistent: yes``.
     - :ref:`deliver-packages-config-update`
   * - A key change
     - ``shirudo keys`` shows the trusted set and the ``.bpf`` keyring
       you expect.
     - :doc:`/operate/maintain/keys`
   * - A reboot into a new UKI
     - ``shirudo version --version-id`` prints the ID you recorded, and
       ``shirudo status --show-full`` shows ``Bound in: initrd``.
     - :doc:`/operate/maintain/upgrade`
   * - Every change
     - Evidence for a fresh nonce passes ``shirudo attest verify`` with
       the config root, the register and the PCR values you expect.
     - :doc:`/operate/run/attest`

The keepalive carries ``config_root``, ``version_id``, ``tree_id`` and
``last_seq``, so a backend shows which targets a rollout has reached.
They are what the target reports about itself, which the evidence
confirms or refutes (:doc:`/reference/formats/keepalive`).

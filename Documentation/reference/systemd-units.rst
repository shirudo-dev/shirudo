..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

systemd units and timers
========================

The units the target package installs, from ``systemd/*.in``,
``systemd/*.timer`` and ``systemd/*.socket``. Every service runs one
command to its end and none is a daemon. All are ``Type=oneshot`` but
``shirudo-enroll.service``, which is ``Type=exec`` so that its retries do
not hold up the boot. Every service sets ``SyslogIdentifier=shirudo``, so what it writes
to standard output and standard error reaches the journal under the same
identifier as the messages it sends to syslog, whatever the name of the
process that runs the binary. A message is in the journal once: under a
unit shirudo sends it to syslog and not to standard error as well.

Units
-----

.. list-table::
   :header-rows: 1
   :widths: 30 38 32

   * - Unit
     - Runs
     - Started by
   * - ``shirudo-initrd.service``
     - ``@bindir@/shirudo init`` in the initrd
     - ``initrd.target``, once per boot
   * - ``shirudo.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo init``
     - ``sysinit.target``, once per boot
   * - ``shirudo-keepalive.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo status --otel``
     - ``shirudo-keepalive.timer``
   * - ``shirudo-xdp-reconcile.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo upatch reconcile``
     - ``shirudo-xdp-reconcile.socket``, ``shirudo-xdp-reconcile.timer``
       and the udev rule below
   * - ``shirudo-map-export.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo upatch map --all``
     - ``shirudo-map-export.timer``
   * - ``shirudo-bpm-repo-update.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo bpm repo update``, then
       ``/run/shirudo/runtime/usr/bin/shirudo bpm upgrade``
     - ``shirudo-bpm-repo-update.timer``
   * - ``shirudo-bpm-tree-sync.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo bpm tree sync``
     - ``shirudo-bpm-tree-sync.timer``
   * - ``shirudo-enroll.service``
     - ``/run/shirudo/runtime/usr/bin/shirudo attest enroll``
     - ``multi-user.target``, once per boot, and itself after a failure

``@bindir@`` in ``shirudo-initrd.service`` is replaced at build time.
It is ``/usr/bin`` in the packages that ``make -C packaging`` builds
and ``$(prefix)/bin`` otherwise, ``/usr/local/bin`` with the default
prefix. Every other service starts the mounted runtime image's binary,
``/run/shirudo/runtime/usr/bin/shirudo``, directly and requires
``ConditionPathIsMountPoint=/run/shirudo/runtime``.

shirudo-initrd.service
----------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStartPre``
     - ``-mount -o remount,rw /sysroot`` (a failure is ignored)
   * - ``ExecStart``
     - ``@bindir@/shirudo init``: the binary the dracut module copies
       into the initrd at its path on the root file system
   * - ``Type``
     - ``oneshot``, ``RemainAfterExit=yes``
   * - ``ConditionPathExists``
     - ``/etc/initrd-release`` and ``/etc/shirudo/keys/cert.der``. The
       unit is skipped, not failed, when either is missing.
   * - ``After``
     - ``initrd-root-fs.target``, ``tpm2.target``,
       ``systemd-pcrphase-initrd.service``,
       ``systemd-tpm2-setup-early.service``
   * - ``Before``
     - ``initrd.target``, ``initrd-switch-root.target``,
       ``shutdown.target``
   * - ``Conflicts``
     - ``shutdown.target``
   * - ``RequiresMountsFor``
     - ``/sysroot/var/lib/shirudo``
   * - ``DefaultDependencies``
     - ``no``
   * - ``KeyringMode``
     - ``inherit``
   * - ``LimitMEMLOCK``
     - ``infinity``
   * - ``WantedBy``
     - ``initrd.target``

The dracut module ``90shirudo`` installs this unit into the initrd and
enables it there. It never runs in the root file system. No
``OnFailure=`` or failure action is set: when the unit fails, the boot
continues.

shirudo.service
---------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStart``
     - ``/run/shirudo/runtime/usr/bin/shirudo init``
   * - ``Type``
     - ``oneshot``, ``RemainAfterExit=yes``
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``: the unit is skipped when the initrd did
       not mount the runtime image
   * - ``After``
     - ``local-fs.target``, ``systemd-tpm2-setup-early.service``,
       ``systemd-pcrnvdone.service``
   * - ``Before``
     - ``sysinit.target``, ``shutdown.target``
   * - ``Conflicts``
     - ``shutdown.target``
   * - ``RequiresMountsFor``
     - ``/var/lib/shirudo``
   * - ``DefaultDependencies``
     - ``no``
   * - ``KeyringMode``
     - ``inherit``
   * - ``LimitMEMLOCK``
     - ``infinity``
   * - ``WantedBy``
     - ``sysinit.target``

Runtime drop-in
~~~~~~~~~~~~~~~

``shirudo-gen-runtime --unit-output <file>`` writes a drop-in for
``shirudo.service`` to ``<file>`` when it builds the runtime image. It
clears ``EnvironmentFile=`` and ``ExecStart=`` and runs ``init`` from the
runtime image:

.. code-block:: ini

   [Service]
   EnvironmentFile=
   ExecStart=
   ExecStart=/run/shirudo/runtime/usr/bin/shirudo init

The shipped ``shirudo.service`` already starts that command, and its
``EnvironmentFile=`` reset clears a file that an earlier drop-in
names. No other service needs a drop-in: each starts the runtime
image's binary itself. See
:doc:`/operate/deploy/boot-integration`.

shirudo-enroll.service
----------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``Type``
     - ``exec``, with ``RemainAfterExit=yes``
   * - ``ExecStart``
     - ``/run/shirudo/runtime/usr/bin/shirudo attest enroll``
   * - ``After``
     - ``network-online.target``, ``shirudo.service``
   * - ``Wants``
     - ``network-online.target``
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``ConditionPathExists``
     - ``/run/shirudo/bpffs/lsm_link``
   * - ``RequiresMountsFor``
     - ``/var/lib/shirudo``
   * - ``Restart``
     - ``on-failure``, after ``RestartSec=10s`` growing over
       ``RestartSteps=3`` to ``RestartMaxDelaySec=1min``
   * - ``RestartPreventExitStatus``
     - ``3``
   * - ``StartLimitIntervalSec``
     - ``0``
   * - ``TimeoutStartSec``
     - ``2min``
   * - ``LimitMEMLOCK``
     - ``infinity``
   * - ``WantedBy``
     - ``multi-user.target``

The unit enrolls the target's attestation key with the enrollment
service of ``enroll.url`` (:doc:`/reference/cli/attest-enroll`). It is
the one unit that retries itself, where the others run from a timer:

- With ``enroll.url`` unset, or with ``/var/lib/shirudo/enrolled``
  naming this key and service, the command exits 0 at once and the unit
  stays ``active (exited)`` for the rest of the boot.
- When the command fails because the TPM is not ready or the service
  cannot be reached, systemd starts it again after 10 seconds, then
  after longer delays up to one minute, with no limit on how often.
- When the service refuses, the exchange breaks (``enroll_refused``,
  ``enroll_protocol``), the ``enroll.*`` or ``tenant.*`` settings are
  invalid or the token file holds no token, the command exits 3 and the
  unit stays ``failed``: a retry would get the same answer. Once the
  service or the config changed, ``systemctl restart
  shirudo-enroll.service`` tries again.
- ``Type=exec`` ends the start job as soon as the command runs, so a
  service that cannot be reached delays neither ``multi-user.target``
  nor a unit ordered after this one.

``systemctl status shirudo-enroll.service`` shows the outcome, and the
journal the message of each failed attempt.

shirudo-keepalive.service
-------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStart``
     - ``/run/shirudo/runtime/usr/bin/shirudo status --otel``
   * - ``EnvironmentFile``
     - ``-/run/shirudo/config/etc/shirudo/map-export.env`` (optional)
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``After``
     - ``shirudo.service``
   * - ``TimeoutStartSec``
     - ``2min``
   * - ``LimitMEMLOCK``
     - ``infinity``

The keepalive is sent only when ``map_export.otel_endpoint``,
``OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`` or ``OTEL_EXPORTER_OTLP_ENDPOINT``
names an endpoint, and only with its TPM quote: a run whose TPM does not
answer or does not quote fails and sends nothing. See
:doc:`/reference/formats/keepalive`.

A keepalive and a ``bpm tree sync`` do not run at once. Every target
command holds the config operation lock for its whole run, and a sync
holds it until its last operation is applied. A keepalive that starts
during a sync waits up to 30 seconds for the lock; when the sync is
still running then, that run fails and sends nothing, and the next
run of the timer tries again. A sync that fetches and applies for
minutes therefore leaves a gap of about that length in the node's
keepalives, which a backend's threshold for a stale node must allow
for.

shirudo-xdp-reconcile.service
-----------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStart``
     - ``/run/shirudo/runtime/usr/bin/shirudo upatch reconcile``
   * - ``After``
     - ``shirudo.service``
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``ConditionPathExists``
     - ``/run/shirudo/bpffs/lsm_link``
   * - ``StartLimitIntervalSec``
     - ``0``, as a burst of new veths would otherwise disable it
   * - ``TimeoutStartSec``
     - ``2min``
   * - ``LimitMEMLOCK``
     - ``infinity``

The rule ``90-shirudo-xdp-reconcile.rules`` in
``/usr/lib/udev/rules.d`` starts it through ``SYSTEMD_WANTS`` when a
network device other than ``lo`` appears. It is not ``RUN+=``, because a
child of ``systemd-udevd`` inherits its seccomp filter and would get no
task mark. A veth peer moving namespace gives the initial namespace no
such event; the socket unit below reports it. The timer
runs a pass 60 seconds after the previous one ends rather than more
often because a device that keeps refusing costs a full retry on every
pass. The unit and the rule are not in the initrd. See :doc:`/reference/cli/upatch-reconcile`.

shirudo-xdp-reconcile.socket
----------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ListenNetlink``
     - ``route 1``: an rtnetlink socket in the group ``RTMGRP_LINK``,
       to which the kernel reports each network device that appears,
       changes, goes or leaves the network namespace
   * - ``After``
     - ``shirudo.service``
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``ConditionPathExists``
     - ``/run/shirudo/bpffs/lsm_link``; with the one above, the
       conditions of the service, as systemd would start a service that
       its condition skips again and again while reports are queued
   * - ``Wants``
     - ``shirudo-xdp-reconcile.service``, so that the devices that were
       there before the socket get a pass when the unit starts
   * - ``TriggerLimitIntervalSec``
     - ``0``: no number of starts fails the unit
   * - ``PollLimitIntervalSec``, ``PollLimitBurst``
     - ``2s`` and ``15``: after 15 starts in 2 seconds, systemd looks at
       the socket again when the 2 seconds are over
   * - ``WantedBy``
     - ``sockets.target``

systemd holds the socket and starts ``shirudo-xdp-reconcile.service`` at
the first report. No process of shirudo runs between reports. The
service gets the socket as descriptor 3 whenever it starts, from the
timer and the udev rule too. systemd does not start the socket unit
while the service runs. To start both units by hand on a running target,
start the socket first: the timer starts a pass at once.

Before it runs its command, ``shirudo`` drops the reports queued on the
socket without reading them. When there were any, it waits until none
arrived for 100 ms, and for a second at most. A burst of changes is one
pass that way, and the pass reads every device itself. A report that
arrives after the wait stays queued, and systemd starts the next pass
with it once the service has exited.

When the socket's buffer overflows, the kernel drops the reports that do
not fit and, unless the socket has ``NETLINK_NO_ENOBUFS``, leaves an
error pending on it. systemd fails a socket unit for good when it finds
an error on its socket. shirudo therefore sets the option before it
drops the reports, and dropping them clears an error an earlier overflow
left. The reports that fit stay queued and start the next pass.

systemd never reads the socket, so it starts a service again at once
that exits with reports queued. shirudo therefore drops them before
anything that can fail, the check of the config image included. The
polling limit holds back a pass that cannot get that far, for example
one that fails to lock its memory. The unit has no trigger limit:
systemd fails a socket unit for good when it is reached, by default at
20 starts in 2 seconds, and a pass that lasts at least the 100 ms it
waits would come close to that on a node that keeps making devices.

Only the kernel and a task with ``CAP_NET_ADMIN`` can send to the
socket. A report starts a pass and decides nothing in it. The timer
stays as the backstop for what no report covers: a link that its device
refused, and a device removed in the namespace it moved to. The unit is
not in the initrd.

shirudo-map-export.service
--------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStart``
     - ``/run/shirudo/runtime/usr/bin/shirudo upatch map --all``
   * - ``EnvironmentFile``
     - ``-/run/shirudo/config/etc/shirudo/map-export.env`` (optional)
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``ConditionPathExists``
     - ``/run/shirudo/bpffs/lsm_link``
   * - ``After``
     - ``shirudo.service``
   * - ``TimeoutStartSec``
     - ``5min``
   * - ``LimitMEMLOCK``
     - ``infinity``

The destinations come from the ``map_export.*`` settings, see
:doc:`/reference/configuration`.

shirudo-bpm-repo-update.service
-------------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStart``
     - ``-/run/shirudo/runtime/usr/bin/shirudo bpm repo update`` (a failure is ignored), then
       ``/run/shirudo/runtime/usr/bin/shirudo bpm upgrade``
   * - ``EnvironmentFile``
     - ``-/etc/shirudo/bpm/environment`` (optional)
   * - ``Wants``
     - ``network-online.target``
   * - ``After``
     - ``network-online.target``, ``shirudo.service``
   * - ``RequiresMountsFor``
     - ``/etc/shirudo/bpm``, ``/var/lib/shirudo``
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``TimeoutStartSec``
     - ``30min``
   * - ``LimitMEMLOCK``
     - ``infinity``

``bpm repo update`` refreshes the index of every repository in
``registries.d``. ``bpm upgrade`` then installs, for every package
installed from a repository, the highest version in its cached index
when that version is newer than the installed one. A package pulled
directly is left alone. See
:doc:`/operate/run/deliver-packages`.

shirudo-bpm-tree-sync.service
-----------------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Setting
     - Value
   * - ``ExecStart``
     - ``/run/shirudo/runtime/usr/bin/shirudo bpm tree sync``
   * - ``EnvironmentFile``
     - ``-/etc/shirudo/bpm/environment`` (optional)
   * - ``Wants``
     - ``network-online.target``
   * - ``After``
     - ``network-online.target``, ``shirudo.service``
   * - ``RequiresMountsFor``
     - ``/etc/shirudo/bpm``, ``/var/lib/shirudo``
   * - ``ConditionPathIsMountPoint``
     - ``/run/shirudo/runtime``
   * - ``TimeoutStartSec``
     - ``30min``
   * - ``LimitMEMLOCK``
     - ``infinity``

``bpm tree sync`` exits 0 without contacting a registry when no
``upatch-tree.conf`` is configured. When the file names a tree service,
each run asks the service first which tree the target follows.

Timers
------

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Timer
     - Schedule
   * - ``shirudo-keepalive.timer``
     - ``OnBootSec=5s``, ``OnUnitInactiveSec=60s``, ``AccuracySec=1s``
   * - ``shirudo-xdp-reconcile.timer``
     - ``OnBootSec=5s``, ``OnUnitInactiveSec=60s``, ``AccuracySec=1s``
   * - ``shirudo-map-export.timer``
     - ``OnBootSec=5s``, ``OnUnitInactiveSec=60s``, ``AccuracySec=1s``
   * - ``shirudo-bpm-repo-update.timer``
     - ``OnBootSec=0s``, ``OnUnitInactiveSec=60s``, ``AccuracySec=1s``
   * - ``shirudo-bpm-tree-sync.timer``
     - ``OnBootSec=60s``, ``OnUnitActiveSec=60s``, ``Persistent=true``,
       ``AccuracySec=1s``

Each timer starts the service of the same name and is
``WantedBy=timers.target``. ``OnUnitInactiveSec=`` counts from the end of
the previous run, ``OnUnitActiveSec=`` from its start.

``shirudo-bpm-tree-sync.timer`` starts the next sync a minute after the
start of the last one, whether that one failed or not. A sync that
fails because the tree service gives no answer changes nothing on the
target, and the next one asks again (``t9121``).

Memory lock
-----------

Every ``shirudo`` and ``shirudo-build`` process calls ``mlockall()``
before it dispatches a command and exits with status 1 when that fails
(``hardening: cannot lock process memory``). Every service sets
``LimitMEMLOCK=infinity`` for that reason.

Enablement
----------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Installer
     - What it enables
   * - Target ``.deb`` and ``.rpm``
     - On install: ``systemctl enable`` of ``shirudo.service``, the
       five timers and ``shirudo-xdp-reconcile.socket``, for the next
       boot, and ``udevadm control --reload``. Nothing is started. On
       removal: ``disable --now`` of the five timers and the socket
       unit, and ``disable`` of ``shirudo.service``.
   * - Target tarball (``install.sh``)
     - ``systemctl daemon-reload`` only.
   * - dracut module ``90shirudo``
     - ``shirudo-initrd.service``, inside the initrd it builds.

The operator package installs no units.

Related
-------

- :doc:`/reference/environment` for the variables the
  ``EnvironmentFile=`` files set
- :doc:`/reference/configuration` for the settings the services
  read
- :doc:`/reference/cli/init`, :doc:`/reference/cli/status`,
  :doc:`/reference/cli/upatch-map` and :doc:`/reference/cli/bpm` for the
  commands the services run
- :doc:`/operate/deploy/boot-integration` for installing the units with the
  runtime image

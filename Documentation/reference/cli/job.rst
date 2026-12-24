..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo job
===========

Run the job upatches a target has loaded, or list them with the result of
their last run.

Runs on: target, as root with the runtime binary. Requires: ``job.enabled``
in the signed config for ``run``. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo job run
   shirudo job list

Description
-----------

A job upatch (``type`` 4, see :doc:`/reference/formats/upatch-format`) is
a signed LuaJIT script with the spec it runs under. Loading one, through
``shirudo upatch load`` or a tree, verifies it, writes its archive to
``/var/lib/shirudo/upatches`` and measures it as a ``job_load`` event.
Nothing runs at load. Unloading removes the archive and measures a
``job_unload``. :doc:`/reference/cli/build` builds one.

run
~~~

``run`` is what ``shirudo-job.timer`` starts, see
:doc:`/reference/systemd-units`. It reads the signed config, then runs
each loaded job that is due one after another. A job is due when it has
not run with its current payload, or when its schedule is not ``0`` and
that many seconds have passed since its last start. A job with schedule
``0`` runs once per payload.

A job is refused, reported as ``refused`` and not run, when its UID is
not in ``job.uids`` or is 0 without ``job.allow_root``, or when its time
limit or output limit is above ``job.timeout_max_s`` or
``job.output_max``. With ``job.enabled`` off ``run`` runs nothing and
exits 0.

Each run:

#. Makes a directory below ``job.dir``, mode ``0700`` and owned by the
   job's UID, and a cgroup of its own with ``memory.max`` set to
   ``job.memory_max`` and ``pids.max`` to ``job.pids_max``. A kernel
   built without the memory or the pids cgroup controller cannot enforce
   that limit: ``run`` logs a warning at its start and the job runs
   without it. The kill at the end of a run does not need either
   controller.
#. Starts ``/usr/libexec/shirudo/shirudo-job-host`` in that cgroup as the
   job's UID and GID, with no supplementary groups, ``no_new_privs`` set,
   no capabilities, the directory as its working directory, and the
   script on descriptor 3. The host is not part of the runtime, so the
   exec ends the seal mark the runner carried. The script sees the
   ``base``, ``table``, ``string``, ``math``, ``os`` and ``io``
   libraries, and no ``package``, ``debug``, ``jit`` or ``ffi``.
#. Reads standard output and standard error, keeps up to the job's
   output limit and drops and counts the rest.
#. Ends the run when the script's process exits or its time limit
   passes, and kills every process left in the cgroup.
#. Removes the cgroup and the directory, without following a symlink or
   crossing a mount.

The result is ``exited`` with the status, ``signaled`` with the signal,
``timeout``, ``refused`` or, for a run that a reboot or a crash cut off,
``interrupted``.

Output goes to the unit's standard output and error, and so the journal,
and, when ``map_export.otel_endpoint`` or the OTLP environment names an
endpoint, to OTLP as log records of the scope ``shirudo.job``:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Record
     - Attributes
   * - ``shirudo.job.output``
     - ``shirudo.job.name``, ``shirudo.job.stream`` (``stdout`` or
       ``stderr``), ``shirudo.job.chunk``, and ``shirudo.job.utf8``,
       ``false`` when bytes that are not UTF-8 were replaced by ``?``.
   * - ``shirudo.job.result``
     - ``shirudo.job.name``, ``shirudo.job.payload_sha256``,
       ``shirudo.job.result``, ``shirudo.job.code_kind``,
       ``shirudo.job.code``, ``shirudo.job.output_kept``,
       ``shirudo.job.output_dropped``, ``shirudo.job.start`` and
       ``shirudo.job.end`` in seconds since the epoch.

The unit needs ``Delegate=yes`` for the cgroups. Jobs run in the order
the archives list, not in parallel, and ``job.dir_max`` is not enforced.

list
~~~~

``list`` prints one line per loaded job: its name, schedule (``once`` or
``every <n>s``), UID, time limit and the result of its last run, or
``never run``.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - ``run`` ran the due jobs, whatever their results, or ``jobs are
       off``. ``list`` printed the jobs.
   * - 1
     - A ``job.*`` setting is invalid, the OTLP or tenant setup failed,
       the state directory or its lock cannot be made, the cgroup cannot
       be set up (the unit lacks ``Delegate=yes``), or the loaded jobs
       cannot be read.
   * - 2
     - A usage error.

Related
-------

- :doc:`/reference/systemd-units`
- :doc:`/reference/configuration`
- :doc:`/reference/eventlog`

..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo upatch java-metrics
===========================

Runs on the target as root with the runtime binary, after ``init`` has
finished. The commands update registration maps without extending the
measurement register.

Usage
-----

.. code-block:: text

   shirudo upatch java-metrics <register|confirm|revoke> --pidfd <fd>

Description
-----------

The Java shield enrollment tool calls these operations on the target as
root. Load ``java-watch``, ``metrics-bridge`` and ``java-pqc-tls`` first.
The pidfd identifies a JVM ``java-watch`` has recorded. The commands update
the registration maps and add no measurement event.

``register`` writes a status byte, the 32 hexadecimal characters of the
nonce, and a newline to a pipe on standard output. Status ``1`` indicates
a new nonce, ``0`` a pending registration, and ``2`` a confirmed registration.

``confirm`` reads the nonce from standard input and marks the registration
confirmed when the bridge has received its acknowledgment. ``revoke`` reads
the nonce from standard input and clears a matching registration.

Options
-------

.. list-table::
   :header-rows: 1

   * - Option
     - Meaning
   * - ``--pidfd <fd>``
     - The pidfd the local enrollment tool passes to the command.

Exit status
-----------

``0`` on success, ``1`` if registration fails, and ``2`` for invalid usage.

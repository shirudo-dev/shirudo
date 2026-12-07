..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo backend
===============

Call the services of the example backend from a command line: the tree
service, the upatch service and the enrollment service of
:src:`tools/backend/enroll-server`. Every subcommand makes one call of a
service's API and prints the document the service answers with.

Runs on: operator host. Requires: the operator package, a service to
call and, for every call but ``health``, a token the service accepts.
Changes measured state: no. A target does not ship the command:
``shirudo`` hands it to the separate ``shirudo-backend`` binary, which
only the operator package installs.

Usage
-----

.. code-block:: none

   shirudo backend health --service <url> [--ca <path>]

Every option takes its value after ``=`` or as the next argument.

Description
-----------

``shirudo backend`` is a client and nothing more. It keeps no state,
reads no ``shirudo.conf`` and holds no key: what a call may do is
decided by the service from the token the call shows it. It runs in
``shirudo-backend``, which ``shirudo`` executes as it executes
``shirudo-build`` (:ref:`the operator helpers <cli-operator-helper>`):
``$SHIRUDO_BACKEND``, then ``shirudo-backend`` in the package's libexec
directory, then ``shirudo-backend`` on ``PATH``.

A call goes over TLS 1.3 with the hybrid key exchange every connection
of ``shirudo`` uses, to an ``https`` URL only, and follows no redirect.
``--ca`` names a certificate to trust besides the system's, for a
service whose certificate a private authority issued. The command waits
at most 10 seconds for the connection and 30 seconds for the reply.

When the service answers with status 200, the command writes the
answer to standard output, with a newline after it when it ends in
none, and exits with 0. Any other status is a refusal: the command
prints the status and the first line of the service's text on standard
error and exits with 1. An answer larger than 2 MiB is refused.

``health`` asks a service whether it runs, with ``GET /healthz``, which
each of the three services answers with ``ok`` and without a token.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 28 16 56

   * - Option
     - Default
     - Meaning
   * - ``--service <url>``
     - required
     - The service to call, as ``https://<host>[:<port>]`` without a
       path.
   * - ``--ca <path>``
     - none
     - A PEM certificate to trust besides the system's authorities.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The service answered with status 200 and the answer was written.
   * - 1
     - The service refused the call, gave no reply or a reply that is
       too large, or the answer could not be written.
   * - 2
     - A usage error: ``--service`` missing, an unknown subcommand or
       option, an option given twice, a value missing, or an argument.
   * - 127
     - The ``shirudo-backend`` helper is missing or cannot be executed.

Files and environment
---------------------

- ``SHIRUDO_BACKEND``: the helper to execute
- ``PATH``: searched for ``shirudo-backend`` last

Examples
--------

Ask the tree service of a local stack whether it runs:

.. code-block:: console

   operator$ shirudo backend health --service https://127.0.0.1:8444 --ca backend-ca.pem
   ok

Related
-------

- :doc:`shirudo`
- :doc:`/operate/backend/tree-server`
- :doc:`/operate/backend/upatch-server`
- :doc:`/operate/backend/enroll-server`

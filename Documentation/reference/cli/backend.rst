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

   shirudo backend tree put <tree-id> --endpoint <oci-url> --reference <ref> <call>
   shirudo backend group put <group> --tree <tree-id> <call>
   shirudo backend node put <ak-name> --group <group> <call>
   shirudo backend (tree | group | node) (get | delete) <name> <call>
   shirudo backend (tree | group | node) list [--after <name>] [--limit <n>] <call>
   shirudo backend health --service <url> [--ca <path>]

``<call>`` is ``--service <url> --token-file <path> [--ca <path>]``.
Every option takes its value after ``=`` or as the next argument.

Description
-----------

``shirudo backend`` is a client and nothing more. It keeps no state and
holds no key: what a call may do is decided by the service from the
token the call shows it. It runs in
``shirudo-backend``, which ``shirudo`` executes as it executes
``shirudo-build`` (:ref:`the operator helpers <cli-operator-helper>`):
``$SHIRUDO_BACKEND``, then ``shirudo-backend`` in the package's libexec
directory, then ``shirudo-backend`` on ``PATH``.

A call goes over TLS 1.3 with the hybrid key exchange every connection
of ``shirudo`` uses, to an ``https`` URL only, and follows no redirect.
A host that ``tls.classical_hosts`` of ``shirudo.conf`` names may
answer with a classical group (:doc:`/reference/configuration`).
``--ca`` names a certificate to trust besides the system's, for a
service whose certificate a private authority issued. The command waits
at most 10 seconds for the connection and 30 seconds for the reply.

When the service answers with status 200, the command writes the
answer to standard output, with a newline after it when it ends in
none, and exits with 0. Any other status is a refusal: the command
prints the status and the first line of the service's text on standard
error and exits with 1. An answer larger than 2 MiB is refused.

``--token-file`` names a file that holds the operator's token, a JWT
of the service's issuer (:ref:`tree-service-token`), on one line. The
token goes in the ``Authorization`` header and never on a command line.
Under ``/etc/shirudo`` and ``/var/lib/shirudo`` the file must belong to
root or to the user who runs the command, and nobody else may read it.

``health`` asks a service whether it runs, with ``GET /healthz``, which
each of the three services answers with ``ok`` and without a token.

Tree service
~~~~~~~~~~~~

``tree``, ``group`` and ``node`` are the operator API of the tree
service (:doc:`/reference/formats/tree-service`), on the address of its
``--admin-listen``. A tree record says where a tree is published, a
group names the tree its nodes follow, and a node is in one group. All
three belong to the tenant the token names.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Command
     - Call
   * - ``tree put <tree-id>``
     - ``PUT /v1/trees/<tree-id>`` with the ``endpoint`` and
       ``reference`` of the options
   * - ``group put <group>``
     - ``PUT /v1/groups/<group>`` with the ``tree_id`` of ``--tree``
   * - ``node put <ak-name>``
     - ``PUT /v1/nodes/<ak-name>`` with the ``group`` of ``--group``
   * - ``tree get``, ``group get``, ``node get``
     - ``GET`` of the record's path
   * - ``tree delete``, ``group delete``, ``node delete``
     - ``DELETE`` of the record's path. Prints the record that was
       deleted.
   * - ``tree list``, ``group list``, ``node list``
     - ``GET /v1/trees``, ``/v1/groups`` or ``/v1/nodes``

A ``put`` stores the record in place of the one of that name. A list
holds as many entries as the service's policy allows. When the tenant
has more, the answer has a ``next`` member: pass it to ``--after`` for
the entries that follow. ``--limit`` asks for fewer entries; the
service answers a larger number with as many as its policy allows.

A name is a letter, a digit or one of ``-``, ``.``, ``_``, ``~`` and
``+`` throughout, so that it stands in the path as it is. The service
checks the form of each kind of name and of every value.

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
   * - ``--token-file <path>``
     - required, but for ``health``
     - The file that holds the operator's token.
   * - ``--endpoint <oci-url>``
     - required
     - ``tree put``: the repository the tree is published in,
       ``oci://<host>[:<port>]/<repository>``.
   * - ``--reference <ref>``
     - required
     - ``tree put``: the tag or ``sha256:<digest>`` a node fetches.
   * - ``--tree <tree-id>``
     - required
     - ``group put``: the tree the nodes of the group follow.
   * - ``--group <group>``
     - required
     - ``node put``: the group the node is in.
   * - ``--after <name>``
     - none
     - ``list``: answer with the entries whose name sorts after this
       one.
   * - ``--limit <n>``
     - the policy's
     - ``list``: answer with at most ``<n>`` entries, 1 to 9999.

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
     - A usage error: ``--service``, ``--token-file`` or an option a
       ``put`` requires missing, an unknown subcommand or option, an
       option given twice, a value missing, a name that cannot stand in
       a path, a ``--limit`` out of range, or an argument too many.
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

Store a tree, a group on it and a node in the group:

.. code-block:: console

   operator$ shirudo backend tree put fleet-base --endpoint oci://registry.example.com/shirudo/fleet-base --reference stable --service https://127.0.0.1:8445 --ca backend-ca.pem --token-file operator.token
   {"schema":"shirudo.tree.record/1","tree_id":"fleet-base","endpoint":"oci://registry.example.com/shirudo/fleet-base","reference":"stable"}
   operator$ shirudo backend group put prod --tree fleet-base --service https://127.0.0.1:8445 --ca backend-ca.pem --token-file operator.token
   {"schema":"shirudo.tree.group/1","group":"prod","tree_id":"fleet-base"}
   operator$ shirudo backend node put <ak-name> --group prod --service https://127.0.0.1:8445 --ca backend-ca.pem --token-file operator.token
   {"schema":"shirudo.tree.node/1","ak_name":"000b...","group":"prod"}

Read the groups 20 at a time:

.. code-block:: console

   operator$ shirudo backend group list --limit 20 --service https://127.0.0.1:8445 --ca backend-ca.pem --token-file operator.token
   {"schema":"shirudo.tree.groups/1","groups":[...],"next":"prod"}
   operator$ shirudo backend group list --limit 20 --after prod --service https://127.0.0.1:8445 --ca backend-ca.pem --token-file operator.token

A refusal names the status the service answered with:

.. code-block:: console

   operator$ shirudo backend tree delete fleet-base --service https://127.0.0.1:8445 --ca backend-ca.pem --token-file operator.token
   backend tree delete: the service refused the call with status 409: ...

Related
-------

- :doc:`shirudo`
- :doc:`/reference/formats/tree-service`
- :doc:`/operate/backend/tree-server`
- :doc:`/operate/backend/upatch-server`
- :doc:`/operate/backend/enroll-server`

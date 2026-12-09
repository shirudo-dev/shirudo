..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Tutorial
:audience: Operators, upatch authors

Set up the backend
==================

In this tutorial you start what a target pulls from and reports to, on
your own host: an OCI registry, an OpenTelemetry Collector and the
example backend of :src:`tools/backend/`, a ClickHouse that checks every
keepalive a target sends. You enroll the test target in the backend and
read its status there. The use-case guides,
:doc:`live-patching`, :doc:`system-hardening` and
:doc:`runtime-observability`, start from the state this page leaves.

The test VM is configured for these services from its first boot. Its
signed config names the stack's enrollment service,
``https://10.0.2.2:14446``, the stack's tree service,
``shirudo://10.0.2.2:14447``, as the place to ask which upatch tree to
follow, with a tenant token of ``acme``, and ``https://10.0.2.2:14319`` as the collector, and its
timers look for a tree operation and send a keepalive every 10
seconds, where a target's wait a minute. Until the services run, the
timers retry.

Before you begin
----------------

- A shell that may lock memory, which ``shirudo`` does as it starts:

  .. code-block:: console

     operator$ sudo prlimit --pid $$ --memlock=unlimited:unlimited

  ``ulimit -l`` then prints ``unlimited``. Under a lower limit
  ``shirudo`` stops with ``hardening: cannot lock process memory``, and
  ``make vm`` with ``cannot fingerprint the bundle's own certificate``
  or ``cannot read the version_id of the bundle's shirudo``. The limit
  belongs to the shell: set it in each terminal you run the commands of
  this guide in.
- A host that meets the requirements of the :doc:`/start/quickstart`,
  with the test kernel staged and shirudo built as its first three
  sections do: in the root of your checkout, with ``shirudo`` and
  ``shirudo-build`` on ``PATH``
- Docker and ``jq`` on the operator host

Start the services and the target
---------------------------------

1. Start the registry, the collector, the backend and the test VM, and
   load the settings of the stack into your operator shell:

   .. code-block:: console

      operator$ make stack-up && make vm VM_NAME=quickstart
      operator$ . build/test-vm/stack/env

   The first line prints:

   .. code-block:: console

      ...
      OCI: oci://127.0.0.1:15444 (CA: /home/user/shirudo/build/test-vm/stack/ca.pem)
      OTLP: https://127.0.0.1:14319; ClickHouse with the backend: http://127.0.0.1:18124
      Services: tree https://127.0.0.1:14448, upatch https://127.0.0.1:14449, SBOM https://127.0.0.1:14450
      Log in: shirudo backend login --key "$ISSUER_KEY" --issuer shirudo-dev --tenant acme --operator "$USER" --tree "$TREE_SERVICE" --upatch "$UPATCH_SERVICE" --sbom "$SBOM_SERVICE" --ca "$BPM_OCI_CA_FILE"
      Shell: . /home/user/shirudo/build/test-vm/stack/env
      ...
      $ shirudo backend tenant token --output /tmp/shirudo-stack-0123456789abcdef/tenant-token
      Token file:            /tmp/shirudo-stack-0123456789abcdef/tenant-token
      Token digest:          31658fa3a61391b5a3aa5aab2df64736783f2155d7c5df4590f595f11cf73d17
      Config image: the enrollment service at https://10.0.2.2:14446 and the tree service at https://10.0.2.2:14447, with a tenant token of acme
      ...
      Enrollment service: https://127.0.0.1:14446, VMs acme claims: 1
      ...
      [test-vm] booting bzImage with 4 CPUs and 4G memory
      [test-vm] VM ready: name=quickstart state=.../build/test-vm/vms/quickstart qemu_pid=... swtpm_pid=...
      ...
      [test-vm] console: make -C testing vm-console VM_NAME=quickstart
      [test-vm] ssh: make -C testing vm-ssh

   ``make stack-up`` builds ``tools/quote-check/shirudo-quote-check``,
   the checker the backend verifies keepalives with, which
   :doc:`/reference/cli/quote-check` describes. It then runs three
   containers on the host's loopback interface: the registry, the
   collector and a ClickHouse with the schema of
   :src:`tools/backend/sql/` and the checker installed as its
   ``tpm_quote_check`` function. Where the host has ``cargo``, it also
   builds the backend's tree service, upatch service and SBOM service
   and runs them on the host, and prints the command that logs in to
   them, which you run in the next section. ``make vm`` boots the test VM of the
   quickstart, which reaches the services at ``10.0.2.2`` and trusts the
   CA the ``OCI:`` line names. A VM that the quickstart booted before works
   as well: run ``make stack-up`` alone. :ref:`local-dev-stack`
   describes each ``make`` target of this stack, and
   :doc:`/operate/backend/set-up` sets the backend up on a host of your
   own.

   The ``$ shirudo backend tenant token`` line is a command ``make vm``
   ran, shown before its output. It has the tree service make a tenant
   token for ``acme``, and ``make vm`` puts that token in the config
   image the VM boots with. The VM uses it to enroll: it sends the
   token to the enrollment service, which reads from it which tenant
   the VM claims, before it challenges the VM's TPM. The VM sends the
   same token when it asks the tree service for its tree and with its
   telemetry. One token serves every VM of the stack, so these lines
   appear only on the first ``make vm``. :ref:`backend-guide-tenant-token`
   below makes one by hand.

2. Open a root shell on the target, in which ``shirudo`` runs the
   runtime binary:

   .. code-block:: console

      operator$ make -C testing vm-ssh VM_NAME=quickstart

   Commands with the ``target#`` prompt run in this shell.

3. Look at the settings the ``Shell:`` line names, which your shell
   read in the first step:

   .. code-block:: console

      operator$ cat build/test-vm/stack/env
      export PATH='/home/user/shirudo:/home/user/shirudo/tools/shirudo-build:/home/user/shirudo/tools/shirudo-backend':"$PATH"
      KEYS='/tmp/shirudo-test-vm-private-1000/operator-keys/keys'
      export BPM_OCI_CA_FILE='/home/user/shirudo/build/test-vm/stack/ca.pem'
      TREE=oci://127.0.0.1:15444/acme/trees/local-tree
      export CLICKHOUSE_CLIENT='docker exec -i shirudo-dev-clickhouse clickhouse-client'
      ISSUER_KEY='/tmp/shirudo-stack-0123456789abcdef/issuer.pem'
      TREE_SERVICE=https://127.0.0.1:14448
      UPATCH_SERVICE=https://127.0.0.1:14449
      SBOM_SERVICE=https://127.0.0.1:14450

   ``make stack-up`` writes the file, as a ``make`` target cannot set a
   variable in the shell that ran it. It puts ``shirudo`` and
   ``shirudo-build`` of your checkout on ``PATH`` and names the key
   directory, the registry's CA and the tree for the commands of the
   guides. ``shirudo bpm`` reads ``BPM_OCI_CA_FILE`` to verify the
   registry, and the jobs of :src:`tools/backend/jobs/` run the
   ClickHouse client ``CLICKHOUSE_CLIENT`` names. A shell you open later
   has none of them until it reads the file too. The tree does not
   exist yet: the first operation you append creates it.

Log in to the backend
---------------------

1. Log in to the backend's services as an operator of the tenant
   ``acme``, the one the target belongs to:

   .. code-block:: console

      operator$ shirudo backend login --key "$ISSUER_KEY" --issuer shirudo-dev --tenant acme --operator "$USER" --tree "$TREE_SERVICE" --upatch "$UPATCH_SERVICE" --sbom "$SBOM_SERVICE" --ca "$BPM_OCI_CA_FILE"
      Session file:          /home/user/.config/shirudo/backend-session.json
      Issuer:                shirudo-dev
      Tenant:                acme
      Operator:              user

      Services (3):
        NAME                      EXPIRES               URL
        tree                      2026-12-08T18:03:08Z  https://127.0.0.1:14448
        upatch                    2026-12-08T18:03:08Z  https://127.0.0.1:14449
        sbom                      2026-12-08T18:03:08Z  https://127.0.0.1:14450

   This is the ``Log in:`` line ``make stack-up`` printed. The services
   take the tokens of one issuer, whose key the stack made and
   ``ISSUER_KEY`` names. ``login`` signs a token with that key for each
   service, saying that you are an operator of ``acme``, and keeps the
   three in the session file. Every ``shirudo backend`` command of this
   guide and the guides after it takes its service and its token from
   there. A token lasts an hour: when a command says the session's
   token ``expired``, run the line again.
   :doc:`/reference/cli/backend` describes the session, and logging in
   through an identity provider in place of an issuer key.

2. Ask a service who the session speaks for:

   .. code-block:: console

      operator$ shirudo backend session --service tree
      {"schema":"shirudo.session/1","tenant":"acme","operator":"user","audience":"shirudo-tree","expires":1796752988}

   The tree service read the token and answers with what it holds: the
   tenant every call of yours acts in, and you as the operator its log
   of changes names.

.. _backend-guide-claim:

Claim a machine
---------------

A machine enrolls into a tenant only when the tenant claims it. A
claim names the machine by the name of the endorsement key of its TPM
and says what the tenant calls it. ``make vm`` claimed the test target
for ``acme`` before it booted it, so nothing is left to do for it here.
A machine of your own needs the claim from you.

1. List the machines ``acme`` claims:

   .. code-block:: console

      operator$ shirudo backend machine list
      {"schema":"shirudo.tree.machines/1","machines":[{"ek_name":"000b147c52dff150fd76c1109abd110ac3eed24f527a4cd3538e24f7276ccc3c75b2","node_id":"quickstart"}]}

   This is the claim ``make vm`` made: the endorsement key of the VM's
   TPM, and ``quickstart``, the node ID the target enrolls under.

2. Claim the machine yourself, as you would one of your own. The name
   of the key comes from whoever made the TPM, here the test VM's
   builder, which left it in ``enroll.json``:

   .. code-block:: console

      operator$ EK=$(jq -r '.nodes[0].ek_name' build/test-vm/vms/quickstart/enroll.json)
      operator$ shirudo backend machine put "$EK" --node-id quickstart
      {"schema":"shirudo.tree.machine/1","ek_name":"000b147c52dff150fd76c1109abd110ac3eed24f527a4cd3538e24f7276ccc3c75b2","node_id":"quickstart"}

   The claim was there already, so this changes nothing. The service
   checks nothing about the machine: take the name from your records
   of the machine, never from what the machine itself sends.
   ``shirudo backend machine delete "$EK"`` gives a machine up, which
   leaves a node that enrolled as it is and enrolls it no more.

For a machine of your own, the claim is one of three things its
enrollment takes:

- the claim, ``shirudo backend machine put <ek-name> --node-id <name>``;
- a tenant token of yours in its signed config image
  (:ref:`backend-guide-tenant-token`), with the address of the
  enrollment service;
- an endorsement certificate of its TPM that chains to an authority
  the enrollment service trusts, ``tpm.ek_ca`` in its policy, which
  whoever runs the backend decides.

A claim alone enrolls nothing, and so does a token alone.
:doc:`/operate/backend/tree-server` describes the claim, and
:doc:`/operate/backend/enroll-server` what the service checks.

An EC2 instance enrolls another way, and ``machine put`` does not
apply to it. Its NitroTPM has no endorsement certificate, so the
enrollment service asks the EC2 API for the key. It does so in your
own AWS account once you register the account and make a role there
that trusts the backend:

.. code-block:: console

   operator$ shirudo backend aws-account put <account-id> --role shirudo-enroll \
                 --region us-east-1 --tag shirudo=enroll

The answer names what the role's trust policy must hold. An instance of
the account that carries the tag and a tenant token of yours then
enrolls into your tenant, named after its instance ID.
:ref:`tree-server-aws-account` has the role and its two policies. The
stack ``make stack`` starts assumes no roles, so this needs a backend
on AWS whose enrollment service has ``aws_roles`` in its policy
(:doc:`/operate/backend/enroll-server`). Whoever runs a backend can
also give a tenant an account of the backend's own in that policy.

Enroll the target
-----------------

The backend trusts a keepalive only when the attestation key that
signed its quote is enrolled.

The target enrolled itself while it booted. This is possible because
``acme`` claims the VM (:ref:`backend-guide-claim`), and the target's
config names the enrollment service and carries a tenant token of
``acme``.

At boot the target runs ``shirudo attest enroll`` from
``shirudo-enroll.service``. This starts a challenge and response with
the :doc:`enrollment service </operate/backend/enroll-server>`, which
ends with the key in the backend's ``shirudo.enrollments`` table. To
verify, ask the tree service for the node, by the name of its
attestation key:

.. code-block:: console

   operator$ AK=$(jq -r '.nodes[0].ak_name' build/test-vm/vms/quickstart/enroll.json)
   operator$ shirudo backend node get "$AK"
   {"schema":"shirudo.tree.node/1","ak_name":"000b384a13035ce74a05397c2df1837c26832060a048f199cebf270b40c6d1a29b35","group":null,"enrollment":{"node_id":"quickstart","source":"machines:acme"}}

``enrollment`` says the key enrolled, under the name ``quickstart``,
and ``machines:acme`` says what vouched for it: ``acme`` claimed the
machine. ``group`` is ``null`` because no operator has put the
node in a group yet, which the use-case guides do. A key that has not
enrolled into the tenant is ``not found``. The target says the same:

.. code-block:: console

   target# shirudo status | grep Enrollment
   Enrollment:            enrolled as quickstart, as reported by https://10.0.2.2:14446

The backend also judges the build of shirudo a node reports, and
expects none until an operator of the tenant allows one:

1. Allow the build the target runs to the nodes of the tenant:

   .. code-block:: console

      operator$ shirudo backend build put "$(cat build/test-vm/vms/quickstart/shirudo-build)" --note 'test-vm build'
      {"schema":"shirudo.tree.build/1","version_id":"59400f7e494aaa7d25dd4e6205689571ceda217bb77d07ceba6708ed0a372441","note":"test-vm build"}

   A build is named by its ``version_id``, which ``shirudo version
   --version-id`` prints on a target and ``make vm`` wrote to
   ``shirudo-build`` as it built the VM. The target reports it in every
   keepalive, and the backend marks a node ``unhealthy`` while it runs
   a build its tenant has not allowed, so a binary you did not roll out
   stands out. The tree service keeps the build for the tenant of your
   session. Your build differs. :doc:`attest-target` goes through
   credential activation by hand.

2. Read the target's status in the backend:

   .. code-block:: console

      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SYSTEM REFRESH VIEW shirudo.node_status_mv; SYSTEM WAIT VIEW shirudo.node_status_mv"
      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SELECT node_id, status, trust, loaded FROM shirudo.node_status FORMAT PrettyCompactMonoBlock"
         ┌─node_id────┬─status──┬─trust────┬─loaded─┐
      1. │ quickstart │ healthy │ enrolled │      0 │
         └────────────┴─────────┴──────────┴────────┘

   The backend works ``node_status`` out once a minute; the first command
   has it do so at once. The row comes from the keepalives the target
   sends: each is the target's status with a TPM quote over it, and
   ``enrolled`` says that the quote verified against the key the target
   enrolled.

3. Read the checks behind that status:

   .. code-block:: console

      operator$ docker exec -i shirudo-dev-clickhouse clickhouse-client --query "SELECT arrayJoin(log) FROM shirudo.node_status"
      1 signed: pass, enrolled, 0 rejected in the last hour
      2 fresh: pass, last record 2 s ago
      3 reported: pass, verdict ok, cond 0x1555, flags 0, tamper +0, build 59400f7e
      4 chain: no tree
      5 head: no tree
      6 set: no tree
      7 peers: no tree

   Checks 4 to 7 compare what the target applied with the upatch tree,
   and the backend knows no tree of the tenant ``acme`` yet. The target
   follows none either: its sync asks the tree service, which assigns
   it no tree until an operator binds it. The guides create a tree,
   bind the target to it, load it for that tenant and read these lines
   again. :doc:`/operate/backend/status` describes each check.

.. _backend-guide-tenant-token:

Make a tenant token
-------------------

The guide works without this section. It shows the command a node of
your own is onboarded with, the one ``make vm`` ran for the test VM.

1. Make a tenant token, as the operator who logged in:

   .. code-block:: console

      operator$ mkdir -p build/tutorial
      operator$ shirudo backend tenant token --output build/tutorial/tenant-token
      Token file:            build/tutorial/tenant-token
      Token digest:          05d939ca9cea2a5b04a2511a8b3692d5b557b68a3dd82e59bb6a369d36b3b3e7

   The tree service makes a token for your tenant, ``acme``. The file
   holds it, readable by you alone, and the service keeps only its
   digest. The token goes into a node's signed config image as
   ``tenant.token_file``, and the node sends it when it enrolls, when
   it asks for its tree and with its telemetry
   (:doc:`/operate/backend/tree-server`).

   The command is safe to run more than once. Each run makes a new
   token and leaves the earlier ones valid, up to 16 for a tenant, and
   it never overwrites a file that holds one: with the same
   ``--output`` it stops and says the file ``is there already``.

2. List the tenant's tokens:

   .. code-block:: console

      operator$ shirudo backend tenant list
      {"schema":"shirudo.tree.tenant-tokens/1","tokens":[{"token_sha256":"05d939ca9cea2a5b04a2511a8b3692d5b557b68a3dd82e59bb6a369d36b3b3e7","source":"operator","put_by":"user"},{"token_sha256":"31658fa3a61391b5a3aa5aab2df64736783f2155d7c5df4590f595f11cf73d17","source":"operator","put_by":"stack"}]}

   The list has your token and the one ``make vm`` made, which the
   test VM carries, each by its digest and with the operator who made
   it. The service cannot show the tokens themselves. Your digests
   differ.

3. Retire a token that a node should no longer be trusted with, one
   that leaked or that no node needs any more. Here it is the one you
   made, which no node carries:

   .. code-block:: console

      operator$ shirudo backend tenant retire 05d939ca9cea2a5b04a2511a8b3692d5b557b68a3dd82e59bb6a369d36b3b3e7
      {"schema":"shirudo.tree.tenant-token/1","token_sha256":"05d939ca9cea2a5b04a2511a8b3692d5b557b68a3dd82e59bb6a369d36b3b3e7","source":"operator","put_by":"user"}
      operator$ shirudo backend tenant get 05d939ca9cea2a5b04a2511a8b3692d5b557b68a3dd82e59bb6a369d36b3b3e7
      backend tenant get: the service refused the call with status 404: not found
      operator$ rm build/tutorial/tenant-token

   ``tenant retire`` takes the digest, which ``tenant token`` printed
   and ``tenant list`` shows, and answers with the token it retired.
   From then on the token speaks for no node, without a restart of any
   service: a node that still carries it enrolls nowhere and is
   assigned no tree. A node that enrolled with it stays enrolled, and
   is assigned a tree again once its config image carries a token that
   is valid. So before you retire a
   token nodes still carry, make a new one, give those nodes a config
   image with it, and retire the old one last. A token retired twice,
   and one of another tenant, is ``not found``.

Watch the target
----------------

1. Start :doc:`xtop </operate/backend/xtop>` in a second terminal:

   .. code-block:: console

      operator$ make xtop

   xtop is a terminal view of the same tables: the nodes with their
   status, the shields the backend knows as available and the ones each
   node runs. It needs ``bun`` on the host. Leave it running while you
   follow a guide.

Stop the services
-----------------

1. Remove the VM, and the containers with their data, when you are
   done with the guides:

   .. code-block:: console

      operator$ make vm-stop VM_NAME=quickstart
      operator$ make vm-clean VM_NAME=quickstart
      operator$ make stack-down

   Stopping the VM ends the target shell. The VM's disk and TPM state,
   the registry, the tree in it, the backend's tables and the CA are
   gone. A VM that is left running trusts the removed CA, so a stack
   you start later needs a fresh one.

Next steps
----------

- :doc:`live-patching` blocks a kernel vulnerability and guards a JVM
  with upatches the target pulls from the tree.
- :doc:`system-hardening` puts an application in a sandbox.
- :doc:`runtime-observability` collects what runs, connects and reads
  on the target.
- :doc:`/operate/backend/index` explains the backend and its tables.

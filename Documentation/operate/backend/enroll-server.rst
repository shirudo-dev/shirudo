..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Run the enrollment service
==========================

A node reads ``untrusted`` until the backend knows its attestation key
lives in a TPM of yours. :doc:`/operate/run/attest` enrolls one node by
hand and :doc:`enroll-put` loads a builder's records.
:src:`tools/backend/enroll-server` is a service that nodes enroll with
themselves: it decides whether a node's endorsement key belongs to one
of your machines, sends a credential challenge for it, verifies the
answer with ``shirudo attest verify`` and writes the binding to
ClickHouse as ``enroll-put`` does.
:doc:`/reference/formats/enroll` gives the messages.

The service is an example, like the rest of the backend. It can enroll
any key, as an operator running ``enroll-put`` can, so run it where you
would run that job, and in the network of the nodes it serves.

What authorizes a node
----------------------

A provider says where the endorsement key and the authorization come
from. A policy configures one or both.

.. list-table::
   :header-rows: 1
   :widths: 12 44 44

   * - Provider
     - The endorsement key
     - The authorization
   * - ``aws``
     - ``GetInstanceTpmEkPub`` returns the key of the instance the node
       names. A NitroTPM has no endorsement certificate.
     - ``DescribeInstances``: the instance is ``running``, in an account
       and under an AMI the policy lists, with the tags it requires.
   * - ``tpm``
     - The node sends the key and its certificate, which must chain to
       the issuers in ``tpm.ek_ca``.
     - The key's name is in the policy's ``inventory``, or, with
       ``tpm.claims``, a tenant claims it in
       ``shirudo.tenant_machines``.

Every node also names the tenant it enrolls into, with the tenant's
token from its config image (``tenant.token_file``,
:doc:`/reference/configuration`). The token is a secret every node of
the tenant holds, so it only chooses the tenant: the instance's account
or the endorsement key has to be one the policy gives that tenant too.
A token that leaks lets nobody enroll a machine of another tenant's, or
one that is not yours at all. The service records the tenant with the
binding, and a key enrolled in one tenant is refused in another as
``rebound``.

The service knows a token by its SHA-256. It looks for the digest in
its policy first, under ``tenants.<name>.tokens``. A digest no tenant of
the policy names it looks up in ``shirudo.tenant_tokens``, among the
rows whose ``source`` is ``operator`` and that are not removed
(:doc:`tables/reference`). The tenant such a row gives has to be one
the policy names, because only the policy says which accounts and
endorsement keys are the tenant's. The service asks the table for
every such request and remembers no answer, so a token whose row is
removed enrolls nothing from the next request on, without a restart.

On ``tpm`` the two checks do different jobs. The inventory says the
machine is yours. The certificate guards against an inventory entry
recorded from a key that is in no TPM, by an installer on a compromised
machine for example. A genuine TPM that is not in the inventory is
refused.

With ``tpm.claims`` a tenant's operator does the inventory's job for
the tenant's own machines: a key the inventory lacks enrolls into the
tenant that claims it through the tree service (:doc:`tree-server`,
"Claim a machine"), and only with a token of that tenant. The tenant
need not be in this policy, which is how a tenant made at a login
enrolls its nodes. The service reads the claim at every request and
remembers none. The certificate must still chain to ``tpm.ek_ca``: you
decide which TPM makers the backend takes, and each tenant which of
their machines are its own. Without ``tpm.claims`` the table is not
read.

Everything a node sends is a claim. The service encrypts the credential
to the key the provider vouches for and binds it to the name of the
attestation key the node claims, so only that TPM, with that
attestation key in it, recovers the credential. A false claim gets a
challenge nobody can answer.

Build it
--------

The crate needs the Rust release ``rust-toolchain.toml`` names, CMake
and a C compiler, which its TLS library builds with.

.. code-block:: console

   $ cd tools/backend/enroll-server
   $ cargo build --release --locked

The binary is ``target/release/enroll-server``. The host that runs it
also needs the operator's ``shirudo`` binary, for ``attest challenge``
and ``attest verify``.

Write the policy
----------------

.. code-block:: json

   {"challenge_ttl_s": 600,
    "expect": null,
    "limits": {"per_ip_burst": 10, "per_ip_per_minute": 10, "commands": 4},
    "aws": {"source": "aws:123456789012",
            "accounts": ["123456789012"],
            "regions": ["eu-central-1"],
            "image_ids": null,
            "require_tags": {"shirudo:group": "prod-eu"},
            "node_id": "instance-id"},
    "tpm": {"source": "inventory:dc1",
            "ek_ca": "/etc/enroll/ek-ca.pem",
            "inventory": {"000b5df9...": "rack3-node07"}},
    "tenants": {"acme": {"tokens": ["4e5d0d1c..."],
                         "aws_accounts": ["123456789012"],
                         "eks": ["000b5df9..."]}}}

The service refuses a policy file with a key it does not know or a key
given twice.

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Key
     - Value
   * - ``challenge_ttl_s``
     - How long a node has to answer a challenge, 1 to 3600 seconds.
       Default 600.
   * - ``expect``
     - ``null``, or pins that ``attest verify`` holds every answer to:
       ``pcrs`` and ``bind_pcrs`` (PCR number to value),
       ``config_root``, ``config_pcr``, ``config_nvpcr``,
       ``require_initrd``, ``strict_anchor`` and
       ``allow_runtime_events``, each the ``attest verify`` option of
       that name (:doc:`/reference/cli/attest`). With pins, a node
       enrolls only from a boot state you expect.
   * - ``limits.per_ip_burst``, ``limits.per_ip_per_minute``
     - Requests one source address may make at once, and how many it
       regains each minute. Default 10 and 10. An IPv6 address counts by
       its /64.
   * - ``limits.commands``
     - ``shirudo`` commands that may run at once. Default 4.
   * - ``aws.source``, ``tpm.source``
     - What vouched, as ``shirudo.enrollments`` records it: 1 to 128
       bytes with no control character.
   * - ``aws.accounts``
     - The account the service's role sees. An instance of another
       account is refused. The service assumes no role in other
       accounts.
   * - ``aws.regions``
     - The regions to look an instance up in, in order.
   * - ``aws.image_ids``
     - The AMIs an instance may run, or ``null`` for any.
   * - ``aws.require_tags``
     - Tags an instance must carry, each with this value.
   * - ``aws.node_id``
     - ``instance-id``: the node is named after its instance.
   * - ``tpm.ek_ca``
     - Absolute path of the PEM bundle of issuers an endorsement
       certificate must chain to.
   * - ``tpm.inventory``
     - Endorsement key name to node ID, for each machine that is yours.
       Take the names from your records of the machines, never from a
       node's request.
   * - ``tpm.claims``
     - ``true`` to also enroll a machine the inventory lacks into the
       tenant that claims its key in ``shirudo.tenant_machines``.
       Default ``false``. The inventory decides first: a key it names
       is never read from the table.
   * - ``tenants``
     - The tenants nodes enroll into, 1 to 1024, by name: a lowercase
       letter or digit and up to 62 of ``a-z``, ``0-9``, ``.``, ``_``
       and ``-``. With ``tpm.claims`` it may be empty.
   * - ``tenants.<name>.tokens``
     - The SHA-256 of each token a node of the tenant may send, 64
       lowercase hex digits. Two while you replace a token. Optional,
       and may be empty: the tenant's nodes then enroll with the
       operator tokens ``shirudo.tenant_tokens`` has for it.
   * - ``tenants.<name>.aws_accounts``
     - The accounts of ``aws.accounts`` whose instances are the
       tenant's.
   * - ``tenants.<name>.eks``
     - The endorsement keys of ``tpm.inventory`` that are the tenant's.

A tenant names at least one account or key. No token, account or key is
given to two tenants.

On ``aws``, whoever can launch an instance in the account under an
allowed AMI and give it the required tags can enroll it. Restrict
``ec2:RunInstances`` and ``ec2:CreateTags`` to match, and set ``expect``
where the AMI alone does not say what the node booted.

Make a tenant token
~~~~~~~~~~~~~~~~~~~

A tenant's token is made in one of two ways. The tree service makes
one for an operator of the tenant who calls it
(:doc:`tree-server`, "Make a tenant token"): its reply has the token,
it stores the digest in ``shirudo.tenant_tokens``, and the policy
needs no digest for it and the service no restart. ``shirudo backend
tenant token --output config/etc/shirudo/tenant-token`` makes that call
and writes the file. Or draw a token by
hand, put it in the tenant's config image and its digest in the
policy:

.. code-block:: console

   $ openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' >config/etc/shirudo/tenant-token
   $ chmod 0600 config/etc/shirudo/tenant-token
   $ sha256sum <config/etc/shirudo/tenant-token
   4e5d0d1c...  -

and name the file in the image's ``etc/shirudo/shirudo.conf``:

.. code-block:: none

   tenant.token_file = /etc/shirudo/tenant-token

The file holds the token and at most one newline after it, whichever
way the token was made. Anyone who reads the image reads the token.
Load the policy's digests into the backend with :doc:`tenants-put`, so
that the rest of the backend knows a token drawn by hand too. A token
the tree service made is in the table from the call that made it, and
an operator retires it there.

Give it a certificate
---------------------

Nodes trust the service through a certificate authority of your own,
whose certificate you put in the config image and name with
``enroll.ca_file`` (:doc:`/reference/configuration`). Renewing the
service's certificate under the same authority touches no node.
Replacing the authority takes a new config image.

The service speaks TLS 1.3 only and offers the key exchange groups
``X25519MLKEM768`` and ``SecP256r1MLKEM768`` only, which is what a
target accepts.

TLS keeps a node's answer private, which carries its eventlog, its
firmware and systemd measurement logs and its config history, and it
keeps a node from being told ``enrolled`` by someone else. It does not
protect the binding: that rests on the credential.

Run it
------

.. code-block:: console

   $ SHIRUDO=/usr/bin/shirudo CLICKHOUSE_USER=enroll \
       CLICKHOUSE_KEY_FILE=/run/credentials/clickhouse.key \
       enroll-server --listen=10.0.0.5:8443 \
       --cert=/etc/enroll/server.pem --key=/etc/enroll/server.key \
       --policy=/etc/enroll/policy.json --clickhouse=http://127.0.0.1:8123

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Variable
     - Purpose
   * - ``SHIRUDO``
     - The operator's ``shirudo`` binary. Default: ``shirudo`` on the
       path.
   * - ``CLICKHOUSE_USER``
     - The ClickHouse user, when the server wants one.
   * - ``CLICKHOUSE_KEY_FILE``
     - A file that holds that user's key.
   * - ``CLICKHOUSE_CA_FILE``
     - PEM roots for an ``https`` ClickHouse URL. Default: the system's.

AWS credentials come from the SDK's usual chain: the instance role, the
environment, a profile.

A unit for it, with the key file as a systemd credential:

.. code-block:: ini

   [Service]
   DynamicUser=yes
   ProtectSystem=strict
   LoadCredential=clickhouse.key:/etc/enroll/clickhouse.key
   Environment=SHIRUDO=/usr/bin/shirudo CLICKHOUSE_USER=enroll
   Environment=CLICKHOUSE_KEY_FILE=%d/clickhouse.key
   ExecStart=/usr/local/bin/enroll-server --listen=10.0.0.5:8443 \
       --cert=/etc/enroll/server.pem --key=/etc/enroll/server.key \
       --policy=/etc/enroll/policy.json --clickhouse=http://127.0.0.1:8123

The service exits with status 0 on ``SIGTERM``, 1 when a file cannot be
read or parsed or it cannot start, and 2 for wrong usage. It reads the
policy once, at start: restart it after a change.

Least privilege
~~~~~~~~~~~~~~~

- IAM, for ``aws``: ``ec2:DescribeInstances`` and
  ``ec2:GetInstanceTpmEkPub``.
- ClickHouse: ``SELECT`` on ``shirudo.enrollments`` and
  ``shirudo.tenant_tokens``, and ``INSERT`` on ``shirudo.enrollments``,
  ``shirudo.nodes`` and ``shirudo.enrollment_records``. With
  ``tpm.claims``, ``SELECT`` on ``shirudo.tenant_machines`` as well.

What it keeps and what it does not
----------------------------------

The service keeps no table of challenges. It seals the credential and
what it decided about a request into the session token, under a key it
draws at start and holds only in memory, and the node sends the token
back with its answer.

- A restart makes outstanding tokens unreadable. A node between its two
  requests gets status 410 and starts over.
- A node can send an answer again until its token expires. The service
  verifies it again, finds the same binding and writes nothing.
- One instance only: a second one cannot open the first one's tokens.

Each answer it verifies leaves a row in ``shirudo.enrollment_records``
(:doc:`tables/reference`). An enrolled row holds the whole answer, so
you can check a binding again without the service:

.. code-block:: console

   operator$ shirudo attest verify --evidence=answer.json --nonce=<nonce> \
       --ak-name=<ak-name> --ek-name=<ek-name> --expect-credential=<credential>

with ``answer``, ``nonce``, ``ak_name``, ``ek_name`` and ``credential``
from the row. A refused row holds the report and the digest of the
answer and leaves after 30 days.

When a load fails between the record and the binding, the node's next
attempt finishes the binding and writes a second enrolled row for the
key. Both verify.

Read its log
------------

The service logs one line per decision to standard error: a challenge
issued, with its nonce, subject and attestation key, a refusal with why,
an enrollment. It never logs a credential or a session token.

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Line
     - What to do
   * - ``refused by policy``
     - Read ``why``: the instance or the endorsement key is not one the
       policy allows. With ``tpm.claims``, ``the endorsement key is not
       in the inventory and no tenant claims it`` is a machine nobody
       has claimed with ``shirudo backend machine put``, and ``the
       endorsement key is claimed by another tenant than the token's``
       a machine whose image carries the token of another tenant than
       the one that claims it. A refused instance stays refused for 5 minutes,
       so one that enrolls before it is ``running`` or tagged waits
       that long.
   * - ``the evidence did not verify``
     - Read the row's ``report`` in ``shirudo.enrollment_records`` for
       the check that failed.
   * - ``the key is bound otherwise``
     - The attestation key is enrolled with another endorsement key or
       node ID, and the node gets ``rebound``. A key is bound once:
       compare the row in ``shirudo.enrollments`` with the policy and
       decide which of the two is wrong. To give an enrolled node
       another name, rename it (:doc:`maintain`) and leave its node ID
       in the policy as it was.
   * - ``DescribeInstances failed``, ``cannot enroll the binding``,
       ``cannot look up the tenant of a token``
     - AWS or ClickHouse did not answer. The node gets status 503 and
       tries again.

Limits
------

- Trust only rises. The service revokes nothing.
- A token's tenant is decided with the request. A node that got its
  challenge before its token's row was removed can still answer it,
  until the challenge expires after ``challenge_ttl_s``.
- Anyone who can reach the service can claim any instance or endorsement
  key. Each claim for an instance or key the policy allows costs one
  ``shirudo attest challenge`` run, within ``limits``.
- The ``aws`` provider has not been run against EC2 by the tests of the
  tree, which use a stand-in for the EC2 API.

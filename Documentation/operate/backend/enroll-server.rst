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
from. A policy configures one or both, and for ``aws`` one or both of
the ways to ask EC2.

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
   * - ``aws``, with ``aws_roles``
     - The same call, made through the role the tenant of the node's
       token made for the service in an account of its own.
     - ``DescribeInstances`` through that role: the instance is
       ``running``, in an account the tenant registers in
       ``shirudo.tenant_aws_accounts``, under an AMI and with the tags
       the registration names.
   * - ``tpm``
     - The node sends the key and its certificate, which must chain to
       the issuers in ``tpm.ek_ca``.
     - The tenant of the node's token claims the key's name in
       ``shirudo.tenant_machines``.

Every node also names the tenant it enrolls into, with the tenant's
token from its config image (``tenant.token_file``,
:doc:`/reference/configuration`). The token is a secret every node of
the tenant holds, so it only chooses the tenant: the instance's account
has to be one the policy gives that tenant too or one the tenant
registers, or the endorsement key one that tenant claims. A token that leaks lets nobody enroll a machine
of another tenant's, or one nobody claimed. The service records the tenant with the
binding, and a key enrolled in one tenant is refused in another as
``rebound``.

The service knows a token by its SHA-256. It looks for the digest in
its policy first, under ``tenants.<name>.tokens``. A digest no tenant of
the policy names it looks up in ``shirudo.tenant_tokens``, among the
rows whose ``source`` is ``operator`` and that are not removed
(:doc:`tables/reference`). On ``aws`` without ``aws_roles`` the tenant
such a row gives has to be one the policy names, because only the
policy says which accounts are the tenant's. The service asks the table for
every such request and remembers no answer, so a token whose row is
removed enrolls nothing from the next request on, without a restart.

On ``tpm`` the two checks do different jobs. The claim says whose the
machine is: an operator of a tenant claims the key through the tree
service (:doc:`tree-server`, "Claim a machine"), with ``shirudo backend
machine put <ek-name> --node-id <name>``, and the service enrolls the
key into that tenant, under that node ID, and only with a token of that
tenant. The certificate guards against a claim recorded from a key that
is in no TPM, by an installer on a compromised machine for example. You
decide which TPM makers the backend takes, with ``tpm.ek_ca``, and each
tenant which machines are its own. The service reads the claim of the
token's tenant alone: what other tenants claim on the same key neither
enrolls the machine there nor keeps it out here. A genuine TPM its
tenant does not claim is refused.

The tenant need not be in this policy, which is how a tenant made at a
login enrolls its nodes. The service reads the claim at every request
and remembers none: a machine claimed now enrolls at its next try
without a restart, and one whose claim is deleted enrolls nowhere from
then on. The policy file names no machine.

With ``aws_roles`` a tenant brings its own AWS account, which is how a
tenant made at a login enrolls its instances. An operator of the tenant
makes a role in the account that trusts your service, and registers the
account with ``shirudo backend aws-account put`` (:doc:`tree-server`,
"Register an AWS account"). For a tenant the policy gives no account,
the service reads the tenant's registrations, and asks EC2 for the
instance through the role of each, in the order of the account IDs and
in each account's regions in the order given, until one knows the
instance.

- The service assumes a role with the external ID ``shirudo:<tenant>``,
  the tenant of the node's token. A role trusts one tenant, so a tenant
  that registers an account of somebody else gets no answer through
  it. Registering proves nothing and need not: the role decides.
- An instance is held to the registration it was found through: its
  account is the registered one, and its AMI and tags are what the
  registration names.
- The node is named after its instance, and the source recorded is
  ``aws-role:<tenant>:<account>``.
- A tenant the policy gives accounts is asked about with the service's
  own credentials, as without ``aws_roles``. Its registrations are not
  read.
- The registrations are read when an instance is first looked for. An
  instance the service then allowed stays allowed for 5 minutes, so one
  of an account that was taken away may still enroll for that long. A
  refusal holds for 5 seconds only, and a tenant with no registration
  enrolls as soon as it has one.
- A role that cannot be assumed is a failed call, and the node is told
  to try again. The other accounts of the tenant are still asked.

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
    "aws_roles": {"partition": "aws", "session_name": "shirudo-enroll"},
    "tpm": {"ek_ca": "/etc/enroll/ek-ca.pem"},
    "tenants": {"acme": {"tokens": ["4e5d0d1c..."],
                         "aws_accounts": ["123456789012"]}}}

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
   * - ``aws.source``
     - What vouched, as ``shirudo.enrollments`` records it: 1 to 128
       bytes with no control character. On ``tpm`` the service records
       ``machines:<tenant>``, the tenant whose claim it enrolled, and
       for an account a tenant registered
       ``aws-role:<tenant>:<account>``.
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
   * - ``aws_roles``
     - Present, even empty, the service enrolls instances of the AWS
       accounts tenants register, through the roles they made for it.
       Absent, it assumes no role.
   * - ``aws_roles.partition``
     - The partition the roles are in: ``aws``, ``aws-us-gov`` or
       ``aws-cn``. Default ``aws``. It is the partition of the
       service's own credentials.
   * - ``aws_roles.session_name``
     - The session name the service assumes a role under, which the
       tenant's CloudTrail shows: 2 to 64 letters, digits and
       ``+=,.@_-``. Default ``shirudo-enroll``.
   * - ``tpm.ek_ca``
     - Absolute path of the PEM bundle of issuers an endorsement
       certificate must chain to.
   * - ``tenants``
     - The tenants the file gives tokens or accounts, up to 1024, by
       name: a lowercase letter or digit and up to 62 of ``a-z``,
       ``0-9``, ``.``, ``_`` and ``-``. With ``tpm`` or ``aws_roles``
       it may be empty, and a tenant it does not name enrolls the
       machines it claims and the instances of the accounts it
       registers.
   * - ``tenants.<name>.tokens``
     - The SHA-256 of each token a node of the tenant may send, 64
       lowercase hex digits. Two while you replace a token. Optional,
       and may be empty: the tenant's nodes then enroll with the
       operator tokens ``shirudo.tenant_tokens`` has for it.
   * - ``tenants.<name>.aws_accounts``
     - The accounts of ``aws.accounts`` whose instances are the
       tenant's.

Without ``tpm`` and ``aws_roles`` a tenant names at least one account.
No token or account is given to two tenants. A policy has ``aws``,
``aws_roles`` or ``tpm``.

On ``aws``, whoever can launch an instance in the account under an
allowed AMI and give it the required tags can enroll it. Restrict
``ec2:RunInstances`` and ``ec2:CreateTags`` to match, and set ``expect``
where the AMI alone does not say what the node booted. With
``aws_roles`` that is each tenant's to do in its own account, and what
it allows reaches its own tenant alone.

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
environment, a profile. With ``aws_roles`` they are also what assumes
the tenants' roles: tell your tenants the ARN of that principal, with
``aws_principal`` in the tree service's policy (:doc:`tree-server`).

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
  ``ec2:GetInstanceTpmEkPub``. For ``aws_roles``: ``sts:AssumeRole``,
  and nothing of EC2 unless the policy has ``aws`` too. A tenant's role
  allows the two EC2 actions.
- ClickHouse: ``SELECT`` on ``shirudo.enrollments`` and
  ``shirudo.tenant_tokens``, and ``INSERT`` on ``shirudo.enrollments``,
  ``shirudo.nodes`` and ``shirudo.enrollment_records``. With ``tpm``,
  ``SELECT`` on ``shirudo.tenant_machines`` as well, and with
  ``aws_roles`` on ``shirudo.tenant_aws_accounts``.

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
       policy allows. ``the token's tenant has no AWS account`` is a
       tenant that the policy gives no account and that registered
       none, or a service without ``aws_roles``. ``the token's tenant
       does not claim the
       endorsement key`` is a machine its tenant has not claimed with
       ``shirudo backend machine put``, or one whose image carries the
       token of another tenant than the one that claims it. A refused
       instance stays refused for its tenant for 5 seconds, so one that
       asks before it is ``running`` or tagged enrolls when
       ``shirudo-enroll.service`` tries again, 10 seconds later.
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
       tries again. With a ``source`` of ``aws-role:<tenant>:<account>``
       the call went through that tenant's role: ``why`` says what STS
       or EC2 answered, which is most often a role that does not exist,
       does not trust your principal under the external ID
       ``shirudo:<tenant>``, or lacks one of the two EC2 actions. It is
       the tenant's to fix.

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

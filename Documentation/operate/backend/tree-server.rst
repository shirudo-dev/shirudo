..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Run the tree service
====================

A node follows one upatch tree. The tree service of
:src:`tools/backend/enroll-server` tells a node which one: the node asks
with the name of its attestation key and its tenant's token, and the
service answers with the
tree's ``tree_id``, the repository it is published in and the reference
to fetch. You say which tree a node follows by putting the node in a
deployment group and binding the group to a tree, through an API of the
service that takes a token for every call.
:doc:`/reference/formats/tree-service` gives the messages of both APIs.

The service stores assignments and answers them, and that is all it
does. It serves no tree and holds no signing key. A node fetches the
tree from the registry and verifies it as :doc:`/reference/formats/upatch-tree`
describes, whoever told it where the tree is.

The service is an example, like the rest of the backend. Run it where
the nodes it serves reach it, and keep its second listener, for
operators, off that network.

Trees, groups, nodes and tenants
--------------------------------

.. list-table::
   :header-rows: 1
   :widths: 16 84

   * - Record
     - What it says
   * - Tree
     - Where a tree is published: its ``tree_id``, the ``oci://``
       repository and the tag or digest a node fetches. The service
       checks all three when you store them, so that it never hands a
       node a value ``shirudo bpm tree sync`` refuses.
   * - Group
     - A deployment group and the tree its nodes are assigned. Binding
       the group to another tree changes the assignment of every node
       in it.
   * - Node
     - The name of a node's attestation key and the group the node is
       in.
   * - Build
     - A build of shirudo the tenant's nodes may run, by its
       ``version_id``, with a note. The backend's node status reads it
       (`Allow a build to your nodes`_).
   * - Tenant token
     - The SHA-256 of a token the tenant's nodes send, who put it and
       whether it comes from the enrollment service's policy or was
       made by this service for an operator. The service keeps no
       token, only digests.

Every record belongs to a tenant, which the caller's token names. A
call reads and changes the records of its tenant only: the trees and
groups of two tenants may have the same names, and the records of
another tenant read as not there. A key belongs to the tenant it
enrolled into, which ``shirudo.enrollments`` records
(:doc:`enroll-server`, :doc:`enroll-put`). Only that tenant binds it;
for any other, and for a key that has not enrolled, the key reads as
not there, status 404. A node whose binding is not in its enrollment's
tenant is assigned no tree.

The service does not delete a tree while a group names it, or a group
while a node is in it. Unbind the nodes, then delete the group, then
the tree.

Build it
--------

The crate needs the Rust release ``rust-toolchain.toml`` names, CMake
and a C compiler, which its TLS library builds with.

.. code-block:: console

   $ cd tools/backend/enroll-server
   $ cargo build --release --locked

The binary is ``target/release/tree-server``. The same build makes
``enroll-server`` (:doc:`enroll-server`). The tree service runs no
other program and needs no ``shirudo`` binary.

Write the policy
----------------

.. code-block:: json

   {"limits": {"per_ip_burst": 1000, "per_ip_per_minute": 1000},
    "assignment_ttl_s": 30,
    "tokens": {"issuer": "https://issuer.example.com",
               "audience": "shirudo-tree",
               "keys_file": "/etc/tree/keys.json",
               "max_lifetime_s": 3600,
               "leeway_s": 60}}

The service refuses a policy file with a key it does not know or a key
given twice.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Key
     - Value
   * - ``limits.per_ip_burst``, ``limits.per_ip_per_minute``
     - Requests one source address may make at once, and how many it
       regains each minute. Default 1000 and 1000: a node asks once a
       minute, so the default serves 1000 nodes behind one address.
       Raise both for a larger site behind one address. Each listener
       counts on its own, and an IPv6 address counts by its /64.
   * - ``limits.list_entries``
     - How many trees, groups or nodes one answer to a list holds, 1 to
       256. Default 256. A caller reads a longer list answer after
       answer, each from the ``next`` of the one before.
   * - ``limits.tenant_machines``
     - How many machines one tenant claims at most, 1 to 1000000.
       Default 1024.
   * - ``limits.tenant_aws_accounts``
     - How many AWS accounts one tenant registers at most, 1 to 64.
       Default 8. Each is a role the enrollment service may have to
       assume to enroll one instance.
   * - ``aws_principal``
     - The ARN of the AWS principal your enrollment service calls EC2
       as, at most 256 bytes. The service shows it to a tenant that
       registers an AWS account, for the trust policy of the tenant's
       role. Leave it out and the reply names none. The tree service
       calls AWS nowhere.
   * - ``assignment_ttl_s``
     - How long the service reuses the answer to a node's query before
       it asks ClickHouse again, 1 to 3600 seconds. Default 30. A change
       you make through the service reaches the next query whatever
       this is: every change drops the answers the service holds.
   * - ``provision.enabled``
     - Whether the service makes a tenant for an account at its first
       login. Default ``false``.
   * - ``provision.max_tenants``
     - How many tenants the service makes at most, 1 to 1000000.
       Default 1000.
   * - ``tokens.issuer``
     - The ``iss`` a token must carry, 1 to 255 bytes.
   * - ``tokens.audience``
     - The value a token's ``aud`` must hold, 1 to 255 bytes. Give the
       service an audience of its own, so that a token your issuer
       makes for another service is not good here.
   * - ``tokens.keys_file``
     - Absolute path of the issuer's public keys, a JWK set. A policy
       names this or ``tokens.keys_url``.
   * - ``tokens.keys_url``
     - The ``https`` URL the issuer publishes its public keys at, a
       JWK set, without credentials. The service fetches it, for an
       issuer that changes its keys on its own.
   * - ``tokens.keys_ca_file``
     - With ``tokens.keys_url``. Absolute path of the PEM roots to
       check that URL's server against. Default: the system's roots.
   * - ``tokens.keys_refresh_s``
     - With ``tokens.keys_url``. How often the service fetches the keys
       again, 60 to 86400 seconds. Default 300.
   * - ``tokens.max_lifetime_s``
     - The longest a token may live from ``iat`` to ``exp``, 1 to 86400
       seconds. Default 3600.
   * - ``tokens.leeway_s``
     - How far the issuer's clock and the service's may differ, 0 to
       300 seconds. Default 60.
   * - ``tokens.tenant_from``
     - Where a caller's tenant comes from. ``claim``, the default, is
       the token's ``tenant``: the issuer decides. ``members`` is the
       rows of ``shirudo.tenant_members`` for the token's ``sub``, for
       an identity provider whose tokens name an account and no tenant.
   * - ``tokens.operator_claim``
     - The claim that holds the operator's name, which the service
       records with every change. Default ``sub``. Name another, such
       as ``email``, for an identity provider that puts an identifier
       of its own in ``sub`` (:doc:`login-provider`).

Issue tokens
------------

The service makes no tokens and keeps none. An issuer of yours signs a
JWT for each operator, and the service checks the signature and the
claims of every call:

- ``iss`` is ``tokens.issuer`` and ``aud`` holds ``tokens.audience``.
- ``iat`` and ``exp`` are there, ``exp`` is at most
  ``tokens.max_lifetime_s`` after ``iat``, and the service's clock is
  between the two. ``nbf`` counts when the token has one.
- ``sub`` is the operator's name, which the service records with every
  change.
- ``tenant`` is the tenant the operator works in. Whoever your issuer
  gives a tenant's name can change that tenant's assignments.

Have the issuer sign with Ed25519 (``EdDSA``) or ECDSA over P-256
(``ES256``), and put its public keys in the key file, each under the
``kid`` its tokens carry:

.. code-block:: json

   {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "2026-11",
              "x": "vAW_gfy6Vu7kSiizF56LLK_Rgr0mpRr_y9CeWGl_wbA"}]}

The service reads the key file once, at start. It refuses a file that
holds a key of another type or any member of a private key. To add or
retire a key, change the file and restart the service.

An identity provider changes its keys on its own, and a file would go
stale. Name the URL it publishes them at in ``tokens.keys_url`` instead,
the ``jwks_uri`` of its configuration. The service fetches the set over
TLS 1.3 at start, and does not start without it. It fetches again every
``tokens.keys_refresh_s`` seconds, and when a token names a ``kid`` it
lacks, then at most once a minute. That token is refused: the call
works when repeated after the fetch. From a fetched set it takes the
Ed25519 and P-256 keys and passes over the others, and it keeps the
keys it has when a fetch fails. A key the provider no longer publishes
is gone at the next fetch. Whoever answers at that URL under a
certificate the service accepts decides whose tokens it takes: give
``tokens.keys_ca_file`` the provider's own CA where it has one.

Make a tenant at the first login
--------------------------------

With an identity provider in front of it, the service can make each
account a tenant of its own, so that nobody writes tenants into a file.
Set ``provision.enabled`` in the policy. The provider's tokens need the
``federated_claims`` Dex adds for the scope ``federated:id``.

``POST /v1/login`` under such a token looks the account up in
``shirudo.users`` by the token's ``sub``. An account it does not find
gets a tenant named ``<connector_id>-<user_id>``, ``github-583231`` for
GitHub's account 583231, a row in ``shirudo.tenant_members`` as its
``owner``, and its row in ``shirudo.users``; the change is logged as
``tenant.put``. Every login answers with the tenants the account has
(:ref:`tree-service-login`).

Anyone the provider signs a token for gets a tenant: who may sign up is
the provider's to decide, by who can log in to it, and
``provision.max_tenants`` bounds how many tenants the service makes. A
tenant made this way has no tree, group or node.

The owner's token names no tenant. Set ``tokens.tenant_from`` to
``members`` in the policy of each service, and a call then acts in the
tenant ``shirudo.tenant_members`` gives the token's ``sub``:

- An account with one tenant acts in it.
- An account with several names one in the header ``Shirudo-Tenant``,
  which ``shirudo backend`` sends. The header chooses among the
  account's tenants and gives it no other: a tenant the account is no
  member of is status 403.
- An account with none is status 403 until it has logged in.

A service reads an account's tenants from ClickHouse and reuses the
answer for 30 seconds, so a membership you end with a ``removed`` row
is gone from each service within that time. With ``members``, a token
that carries a ``tenant`` claim is refused: the issuer of such tokens is
not one whose claims decide a tenant.

Both signatures are classical, not ML-DSA. A stolen token works until
it expires, at most ``tokens.max_lifetime_s`` after it was issued, and
in the one tenant it names: keep that lifetime short. The service has
no list of revoked tokens, so a token you want to end early ends when
you retire its key. An attacker who can forge the issuer's signature
makes tokens for any tenant for as long as the key is in the key file.
Either changes which tree a node is told to follow and nothing else: a
node accepts a tree only under the signatures
:doc:`/reference/formats/upatch-tree` names.

Give it a certificate
---------------------

Both listeners present the certificate of ``--cert``. Issue it from a
certificate authority of your own, so that renewing it under the same
authority touches no node.

The service speaks TLS 1.3 only and offers the key exchange groups
``X25519MLKEM768`` and ``SecP256r1MLKEM768`` only, which is what a
target accepts. A client of the operator API has to offer one of them
too: ``shirudo backend`` does (:doc:`/reference/cli/backend`), and with
curl on OpenSSL 3.5 that is ``--curves X25519MLKEM768``.

Run it
------

.. code-block:: console

   $ CLICKHOUSE_USER=tree \
       CLICKHOUSE_KEY_FILE=/run/credentials/clickhouse.key \
       tree-server --listen=10.0.0.5:8444 --admin-listen=127.0.0.1:8445 \
       --cert=/etc/tree/server.pem --key=/etc/tree/server.key \
       --policy=/etc/tree/policy.json --clickhouse=http://127.0.0.1:8123

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Option
     - Purpose
   * - ``--listen``
     - Where nodes ask for their tree. It serves ``POST /v1/tree`` and
       no path of the operator API.
   * - ``--admin-listen``
     - Where operators call. It serves the operator API and not
       ``POST /v1/tree``. Bind it to an address only operators reach.
   * - ``--cert``, ``--key``
     - The PEM certificate chain and private key of both listeners.
   * - ``--policy``
     - The policy file.
   * - ``--clickhouse``
     - The URL of ClickHouse's HTTP interface, ``http`` or ``https``,
       without credentials.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Variable
     - Purpose
   * - ``CLICKHOUSE_USER``
     - The ClickHouse user, when the server wants one.
   * - ``CLICKHOUSE_KEY_FILE``
     - A file that holds that user's key.
   * - ``CLICKHOUSE_CA_FILE``
     - PEM roots for an ``https`` ClickHouse URL. Default: the system's.

A unit for it, with the key file as a systemd credential:

.. code-block:: ini

   [Service]
   DynamicUser=yes
   ProtectSystem=strict
   LoadCredential=clickhouse.key:/etc/tree/clickhouse.key
   Environment=CLICKHOUSE_USER=tree
   Environment=CLICKHOUSE_KEY_FILE=%d/clickhouse.key
   ExecStart=/usr/local/bin/tree-server --listen=10.0.0.5:8444 \
       --admin-listen=127.0.0.1:8445 \
       --cert=/etc/tree/server.pem --key=/etc/tree/server.key \
       --policy=/etc/tree/policy.json --clickhouse=http://127.0.0.1:8123

The service exits with status 0 on ``SIGTERM``, 1 when a file cannot be
read or parsed or it cannot start, and 2 for wrong usage. It reads the
policy and the key file once, at start: restart it after a change. The
keys of ``tokens.keys_url`` need no restart.

Least privilege
~~~~~~~~~~~~~~~

- ClickHouse: ``SELECT`` and ``INSERT`` on ``shirudo.trees``,
  ``shirudo.deploy_groups``, ``shirudo.node_groups``,
  ``shirudo.tenant_tokens``, ``shirudo.tenant_machines``,
  ``shirudo.tenant_aws_accounts`` and
  ``shirudo.expected_builds``, ``INSERT``
  on ``shirudo.tree_changes`` and ``SELECT`` on
  ``shirudo.enrollments``. With ``tokens.tenant_from`` ``members``,
  ``SELECT`` on ``shirudo.tenant_members`` as well, and with
  ``provision.enabled``, ``SELECT`` and ``INSERT`` on ``shirudo.users``,
  ``shirudo.tenants`` and ``shirudo.tenant_members``.
  :src:`tools/backend/sql/60-access.sql` creates no user for a
  service: create this one with these grants and no other.
- Network: nodes reach ``--listen`` and nothing else of the service.
  Only operators reach ``--admin-listen``.
- The service needs no registry credentials and no access to a signing
  key.

Assign a tree
-------------

Get a token from your issuer into a file and store a tree, a group on
it and a node in the group, with ``shirudo backend``
(:doc:`/reference/cli/backend`). ``<ak-name>`` is the name of the node's attestation key,
the ``ak_name`` that ``shirudo.nodes`` and ``shirudo.enrollments`` have
for the node (:doc:`tables/reference`). The node has to have enrolled
into the tenant of your token:

.. code-block:: console

   $ shirudo backend tree put fleet-base --endpoint oci://registry.example.com/shirudo/fleet-base --reference stable --service https://127.0.0.1:8445 --ca ca.pem --token-file operator.token
   {"schema":"shirudo.tree.record/1","tree_id":"fleet-base","endpoint":"oci://registry.example.com/shirudo/fleet-base","reference":"stable"}
   $ shirudo backend group put prod --tree fleet-base --service https://127.0.0.1:8445 --ca ca.pem --token-file operator.token
   {"schema":"shirudo.tree.group/1","group":"prod","tree_id":"fleet-base"}
   $ shirudo backend node put <ak-name> --group prod --service https://127.0.0.1:8445 --ca ca.pem --token-file operator.token
   {"schema":"shirudo.tree.node/1","ak_name":"000b...","group":"prod"}

``node get`` reads the node back, with how its key enrolled. It answers
for a key that enrolled into your tenant before any group has it, with
``"group":null``, so it also tells you whether a node has enrolled:

.. code-block:: console

   $ shirudo backend node get <ak-name> --service https://127.0.0.1:8445 --ca ca.pem --token-file operator.token
   {"schema":"shirudo.tree.node/1","ak_name":"000b...","group":"prod","enrollment":{"node_id":"rack3-node07","source":"machines:acme"}}

Check what the node is told, as the node asks it, with the token of its
tenant:

.. code-block:: console

   $ curl --cacert ca.pem --tlsv1.3 --curves X25519MLKEM768 \
       -d '{"schema":"shirudo.tree.query/1","ak_name":"<ak-name>","tenant_token":"<token>"}' \
       https://10.0.0.5:8444/v1/tree
   {"schema":"shirudo.tree.assignment/1","status":"assigned","tree_id":"fleet-base","endpoint":"oci://registry.example.com/shirudo/fleet-base","reference":"stable"}

To point a tree at another tag or digest, put the tree
again. ``get`` reads a record back, ``list`` lists the tenant's
records, 256 at a time unless the policy says fewer, and ``delete``
removes one.

Point a target at the service
-----------------------------

A target asks the service when the ``upatch-tree.conf`` of its signed
config image names it (:doc:`/reference/configuration`):

.. code-block:: text

   endpoint = shirudo://10.0.0.5:8444
   ca_file = /etc/shirudo/tree-ca.pem

Put the certificate authority of the service's certificate in the config
source directory as ``etc/shirudo/tree-ca.pem``, so that it is part of
the signed image, with the tenant's token, which ``tenant.token_file``
names (:doc:`enroll-server`, "Make a tenant token"). The service answers
a target only with a token of the tenant its key enrolled into, and
finds a token's tenant in ``shirudo.tenant_tokens``, which
:doc:`tenants-put` loads from the enrollment service's policy and the
service itself writes for the tokens it makes ("Make a tenant token"
below). Any other token is told ``unassigned``. One image then serves
every group: which tree a target
follows is the service's answer, asked at every run of
``shirudo-bpm-tree-sync.timer``. A target the service assigns no tree
syncs nothing and reports that. A target that cannot reach the service
fails its sync and keeps what it has loaded.

Make a tenant token
-------------------

The service makes a token for the caller's tenant on a ``POST`` of
``/v1/tenant-tokens`` with no body
(:doc:`/reference/formats/tree-service`). It draws 32 random bytes,
answers with them in base64url, 43 characters, and stores their SHA-256
in ``shirudo.tenant_tokens`` as a row whose ``source`` is ``operator``
and whose ``put_by`` is the caller.

.. code-block:: json

   {"schema": "shirudo.tree.tenant-token/1",
    "token_sha256": "4e5d0d1c...",
    "source": "operator",
    "put_by": "alice@example.com",
    "token": "At7QthZVvtIZ6BjMkWcDvc67zgKhgweVCplGxEKErss"}

That reply is the one place the token is written. The service does not
keep it, log it or put it in ``shirudo.tree_changes``, and no later
call returns it: a token whose reply was lost is retired and made
again. Put the token in the tenant's config image as the file
``tenant.token_file`` names, as :doc:`enroll-server` describes for a
token drawn by hand.

``shirudo backend tenant token`` makes the call and writes the token
straight to that file, with mode ``0600``, for the tenant the operator
logged in to (:doc:`/reference/cli/backend`):

.. code-block:: console

   operator$ shirudo backend login --key issuer.pem --issuer https://issuer.example.com \
                 --tenant acme --operator alice --tree https://trees.example.com:8445
   operator$ shirudo backend tenant token --output config/etc/shirudo/tenant-token
   Token file:            config/etc/shirudo/tenant-token
   Token digest:          4e5d0d1c...

``shirudo backend tenant list`` prints the digests and ``shirudo
backend tenant retire <digest>`` ends a token.

From the row on, the token is the tenant's for every part of the
backend that reads the table: this service answers a query that
carries it, ingest takes a keepalive with it, and the enrollment
service enrolls a node that sends it, provided its policy names the
tenant and gives it the node's account or endorsement key.

``GET /v1/tenant-tokens`` lists the digests of the tenant's tokens, the
policy's and the made ones, each with its ``source`` and ``put_by``, and
``GET /v1/tenant-tokens/<digest>`` reads one. ``DELETE`` of that path
retires a made token: the service puts its row again with ``removed``
set, and from then on no part of the backend knows a node by it. To
replace a token, make the second, roll out the image that carries it,
then retire the first.

- A tenant has at most 16 made tokens that are not retired. One more is
  status 409, ``too many tokens``: retire one first.
- A token of the policy is listed and read, and not retired here:
  status 409, ``in the policy``. Drop its digest from the policy and
  run :doc:`tenants-put`, which would otherwise load it again.
- A token is named by its digest in every path. A path with the token
  in it is status 400, and whatever logs requests in front of the
  service, and the service's own log at the debug level, then has the
  token: retire it.
- Retiring a token does not unenroll the nodes that enrolled with it.
  They stay the tenant's, and are no longer answered until their image
  carries a token the tenant has.

Allow a build to your nodes
---------------------------

Check 3 of the node status (:doc:`status`) fails a node whose keepalive
reports a build nobody allowed, so that a node running a binary you did
not roll out stands out. An operator of a tenant allows a build to the
tenant's nodes through the service, with no access to ClickHouse:

1. Read the build's ``version_id``. On a target that runs it:

   .. code-block:: console

      target# shirudo version --version-id

2. Allow it, with a note that says what it is:

   .. code-block:: console

      operator$ shirudo backend build put <version-id> --note 'shirudo 2026.11'

   The service stores a row of ``shirudo.expected_builds`` under the
   tenant of your token, with you as ``put_by``, and logs the change in
   ``shirudo.tree_changes``. The node status passes the tenant's nodes
   on that build from its next refresh.

3. Once no node reports the build you replaced, stop allowing it:

   .. code-block:: console

      operator$ shirudo backend build list
      operator$ shirudo backend build delete <old-version-id>

- A build is allowed to the nodes of your tenant only. The nodes of
  another tenant that report it still fail check 3.
- The backend's operator allows a build to every tenant with
  :doc:`maintain`'s :src:`tools/put-shirudo-build`. Those builds are in
  no tenant's list, and no call of the service removes one.
- A node never allows its own build: what it reports about itself is
  what the check is there to judge.
- Allow the build of a release before the nodes upgrade to it, or they
  read as unhealthy until you do.

Claim a machine
---------------

A tenant says which machines are its own, each by the name of the
endorsement key of the machine's TPM:

.. code-block:: console

   operator$ shirudo backend machine put <ek-name> --node-id rack3-node07

The service stores a row of ``shirudo.tenant_machines`` under the
tenant of your token, with you as ``put_by``, and logs the change in
``shirudo.tree_changes``. ``machine delete`` gives the machine up, and
``machine list`` prints the tenant's.

- A claim is your tenant's own. Another tenant can claim the same key,
  and neither sees the other's claim nor is kept from anything by it:
  the machine enrolls into the tenant whose token it carries.
- The service checks nothing about the machine. Take a key's name from
  your records of the machine, never from a request the machine sent.
- The enrollment service's ``tpm`` provider enrolls the machine into
  your tenant under that node ID, once its image carries a tenant token
  of yours, and enrolls no machine nobody claimed
  (:doc:`enroll-server`).
- A tenant claims at most ``limits.tenant_machines`` machines.

.. _tree-server-aws-account:

Register an AWS account
-----------------------

A NitroTPM has no endorsement certificate, so no claim covers an EC2
instance. A tenant registers the AWS account its instances run in
instead, and makes a role there through which the enrollment service
asks EC2 about them. It takes a backend whose enrollment service has
``aws_roles`` in its policy (:doc:`enroll-server`).

1. Register the account, with the name the role will have, the regions
   your instances run in, and a tag that only instances you mean to
   enroll carry:

   .. code-block:: console

      operator$ shirudo backend aws-account put 111122223333 --role shirudo-enroll \
                    --region us-east-1 --tag shirudo=enroll

   The answer has the two values the role must name: ``principal``, the
   AWS principal the backend calls EC2 as, and ``external_id``,
   ``shirudo:`` and the name of your tenant.

2. Write the role's trust policy with them, as ``trust.json``:

   .. code-block:: json

      {"Version": "2012-10-17",
       "Statement": [{"Effect": "Allow",
                      "Principal": {"AWS": "<principal>"},
                      "Action": "sts:AssumeRole",
                      "Condition": {"StringEquals":
                                    {"sts:ExternalId": "<external_id>"}}}]}

   Keep the condition. The backend assumes roles for every tenant with
   the same principal, and the external ID is what says it acts for
   yours: a role without the condition answers for any tenant that
   registers your account.

3. Write what the role allows, as ``allow.json``. The service makes
   these two calls and no other:

   .. code-block:: json

      {"Version": "2012-10-17",
       "Statement": [{"Effect": "Allow",
                      "Action": ["ec2:DescribeInstances",
                                 "ec2:GetInstanceTpmEkPub"],
                      "Resource": "*"}]}

4. Make the role in the account, under the name you registered:

   .. code-block:: console

      operator$ aws iam create-role --role-name shirudo-enroll \
                    --assume-role-policy-document file://trust.json
      operator$ aws iam put-role-policy --role-name shirudo-enroll \
                    --policy-name shirudo-enroll --policy-document file://allow.json

5. Build the image of your instances with a tenant token of yours and
   ``enroll.provider = aws`` (:doc:`enroll-server`, "Make a tenant
   token"), and launch them with a NitroTPM and the tag of step 1. Each
   enrolls at its first boot, named after its instance ID.

The service stores a row of ``shirudo.tenant_aws_accounts`` under the
tenant of your token, with you as ``put_by``, and logs the change in
``shirudo.tree_changes``. ``aws-account delete`` takes the account
away, and ``aws-account list`` prints the tenant's.

- The tree service checks nothing about the account and calls AWS
  nowhere, so step 1 succeeds before the role exists. Another tenant
  can register your account as well, and gains nothing by it: the role
  trusts the backend under your external ID alone.
- ``--region`` names where instances are looked for, in the order
  given. ``--image-id`` and ``--tag`` say what an instance must be:
  whoever can launch an instance in the account that passes them
  enrolls it into your tenant, so restrict ``ec2:RunInstances`` and
  ``ec2:CreateTags`` to match.
- A ``put`` again replaces the registration. The enrollment service
  takes up to 5 minutes to follow a change for an instance it already
  allowed, and 5 seconds for one it refused.
- An instance that does not enroll is refused or told to try again,
  and the reason is in the enrollment service's log, which whoever
  runs the backend reads (:doc:`enroll-server`, "Read its log"): a
  role that cannot be assumed, or an instance that is not ``running``
  or lacks the tag.
- A tenant registers at most ``limits.tenant_aws_accounts`` accounts.

Move a group to another tree
----------------------------

A target leaves the tree it follows for another one only when the other
tree's publication accepts it, which the operator's key signs. The
service's answer alone moves no target that already follows a tree.

#. Publish to the other tree with the first tree named:

   .. code-block:: console

      $ shirudo bpm tree append <package> oci://registry.example.com/shirudo/fleet-canary \
          --tree-id fleet-canary --accept-from fleet-base --keys-dir <dir>

   Every later generation of ``fleet-canary`` carries the list. For the
   way back, publish to ``fleet-base`` with ``--accept-from
   fleet-canary``.
#. Load the other tree into the backend with ``tree-ingest``.
#. Put the group again with the other ``tree_id``.

At its next sync each target of the group unloads what ``fleet-base``
loaded, measures the leave and applies ``fleet-canary`` from its first
operation (:doc:`/reference/formats/upatch-tree`, "Leaving a tree"). A
target whose new tree does not accept its tree fails its sync with
``leave_check`` and stays as it was;
``shirudo.tree_assignments`` shows it with a ``reported_tree_id`` that
differs from its ``tree_id``.

Find the nodes that are not on their tree
-----------------------------------------

The view ``shirudo.tree_assignments`` (:doc:`tables/status`) has the
tree each bound node is assigned beside the ``tree_id`` of the node's
newest keepalive. A node whose record names another tree, or none, does
not follow its assignment:

.. code-block:: sql

   SELECT ak_name, tenant, deploy_group, tree_id, reported_tree_id, reported_at
   FROM shirudo.tree_assignments
   WHERE reported_at IS NOT NULL AND ifNull(reported_tree_id, '') != tree_id;

``reported_at`` is null for a node that has sent no keepalive.

What it keeps and what it does not
----------------------------------

Everything the service knows is in ClickHouse: ``shirudo.trees``,
``shirudo.deploy_groups``, ``shirudo.node_groups``,
``shirudo.tenant_machines``, ``shirudo.tenant_aws_accounts``, the
tenants' rows
of ``shirudo.expected_builds`` and the digests of
``shirudo.tenant_tokens`` (:doc:`tables/reference`). In memory it holds
the answer it last gave each key, which it reuses for
``assignment_ttl_s``, and nothing else.

- A restart loses only those answers. The next query of each node
  looks its assignment up again.
- While ClickHouse is away, a node gets the answer the service last
  gave its key, however old, when the service still holds one: it drops
  them all at a restart and at every change. Any other query gets
  status 503, and so does every operator call.
- One instance only. The service checks that nothing in use is
  deleted, and counts a tenant's made tokens, under a lock of its own
  process. A second instance could delete a tree while the first binds
  a group to it, or make a tenant's seventeenth token.
- It keeps no token and no list of tokens it has seen. A token works
  for every call until it expires.

Each change leaves a row in ``shirudo.tree_changes``: the tenant, the
operator, what was put or deleted and the value a put set. A token
made or retired leaves one too, with the token's digest for a subject.
The service writes that row before the change. When ClickHouse fails
between the two, the caller gets status 503, the row stays, and making
the change again logs it again; a token whose row failed is never
given out, and the next call makes another. A put that changes nothing
writes nothing.

Write the three tables only through the service, and the ``operator``
rows of ``shirudo.tenant_tokens``. It refuses to answer
from a row whose values it would not have stored, with status 503. The
upatch service (:doc:`upatch-server`) is the one other writer: it
stores and removes the record of each tree it publishes in
``shirudo.trees``, with the same checks and a row in
``shirudo.tree_changes``, under a lock of its own.

Read its log
------------

The service logs to standard error: one line for each change it made,
each call it refused and each failure of ClickHouse. It does not log a
node's query that it answered, and it never logs a token.

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Line
     - What to do
   * - ``changed``
     - Nothing: a tree, a group or a node was put or deleted, or a
       tenant token made or retired. The line has the ``tenant``, the
       ``operator``, the ``action`` and its ``subject``, as the row in
       ``shirudo.tree_changes`` does. A token's subject is its digest.
   * - ``operator call refused``
     - Read ``why`` and ``peer``, the caller's address. ``expired``,
       ``not yet valid`` and ``lives too long`` are about the token's
       times: compare the issuer's clock with the service's and the
       token's life with ``tokens.max_lifetime_s``. ``unknown key`` is
       a ``kid`` the key file lacks. ``another issuer`` and ``another
       audience`` are a token made for something else. ``no token`` from
       an address that is not an operator's is someone probing the
       listener.
       ``no tenant: log in first``, ``several tenants: name one`` and
       ``not a member of the tenant`` come with ``operator`` and are
       status 403 for a caller whose token is good: the account has no
       row in ``shirudo.tenant_members``, has several and named none,
       or named a tenant it has no row for.
   * - ``kept the issuer's keys: the fetch failed``
     - Read ``why``. The service could not fetch ``tokens.keys_url`` and
       checks tokens with the keys it has. Tokens under a key the
       provider made since are refused with ``unknown key`` until a
       fetch works.
   * - ``fetched the issuer's keys``
     - Nothing: the line has the number of keys the service now
       holds.
   * - ``refused: too many tenants``
     - An account logged in for the first time and the service has made
       ``provision.max_tenants`` tenants. Raise the setting, or find out
       in ``shirudo.tenants`` who made them.
   * - ``refused: the tenant was made for another account``
     - The tenant a first login would make has a row in
       ``shirudo.tenants`` under another ``sub``. The issuer gave one
       account at a connector two subjects, or someone wrote the row by
       hand: read both rows of ``shirudo.users`` before you change
       either.
   * - ``refused: in use``
     - A tree still has a group, or a group a node. Delete in the order
       node, group, tree.
   * - ``refused: too many machines``
     - The tenant claims ``limits.tenant_machines`` machines. Give up
       those it no longer has, or raise the limit.
   * - ``refused: too many aws accounts``
     - The tenant registers ``limits.tenant_aws_accounts`` AWS accounts.
       Take away one it no longer uses, or raise the limit.
   * - ``refused: too many tokens``
     - The tenant has 16 made tokens. List them and retire one that no
       image carries any more.
   * - ``refused: in the policy``
     - A call tried to retire a token of the enrollment service's
       policy. Drop the digest from the policy and run
       :doc:`tenants-put`.
   * - ``refused: the key did not enroll into the tenant``
     - The key has not enrolled, or enrolled into another tenant. Check
       ``shirudo.enrollments`` for its ``ak_name``; the caller got
       status 404.
   * - ``malformed call``, ``malformed query``
     - Read ``why``: the body is not the message the call takes, or a
       name or a value is not in its form
       (:doc:`/reference/formats/tree-service`).
   * - ``cannot look up an assignment``, ``ClickHouse failed``
     - ClickHouse did not answer, and the caller got status 503 unless
       the service had an earlier answer for the key. When the error
       says that a table holds a row the service did not write, someone
       inserted a tree, a group, a node or a token past the service: put
       the record again through the service, or remove the token's row.

Limits
------

- A node's query proves no key. Anyone who reaches ``--listen``, holds a
  tenant's token, which every config image of the tenant carries, and
  knows the name of an attestation key of that tenant learns the
  ``tree_id``, the repository and the reference that node is assigned.
  Another tenant's token learns nothing of it.
- Whoever can call the operator API for a tenant decides which tree
  each of its nodes is told to follow, and can leave a node without
  one. The service cannot make a node accept a tree that is not signed
  as :doc:`/reference/formats/upatch-tree` requires, and cannot move a
  node that follows a tree to one whose publication does not accept
  that tree. A node that follows no tree yet takes whichever signed
  tree the service names.
- Whoever can call the operator API for a tenant can make a token the
  whole backend takes for that tenant, 16 at a time, and retire the
  made ones. A token alone enrolls no node: the enrollment service
  still holds the node's account or endorsement key against its
  policy. With ``tenant_check`` loose in the backend's settings, a
  token decides which tenant the records of a key that has not
  enrolled are filed under (:doc:`maintain`).
- The service revokes no made token on its own, and none expires.
- The service does not ask the registry whether a tree it stores is
  there, or whether its reference resolves.
- The limit counts by source address. Nodes behind one address share
  its budget, and so do operators behind one address.
- The tests of the tree run the service with tokens of a stand-in
  issuer. No test runs it against an identity provider.

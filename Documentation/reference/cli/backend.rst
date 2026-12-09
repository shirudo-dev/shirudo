..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo backend
===============

Call the services of the example backend from a command line: the tree
service, the upatch service, the SBOM service and the enrollment
service of :src:`tools/backend/enroll-server`. Every subcommand makes one call of a
service's API and prints the document the service answers with.

Runs on: a host in the backend role
(:doc:`/concepts/operator-and-target`). Requires: the operator package,
a service to call and, for every call but ``health``, a token the
service accepts or a session of ``login``.
Changes measured state: no. A target does not ship the command:
``shirudo`` hands it to the separate ``shirudo-backend`` binary, which
only the operator package installs.

Usage
-----

.. code-block:: none

   shirudo backend tree put <tree-id> --endpoint <oci-url> --reference <ref> <call>
   shirudo backend group put <group> --tree <tree-id> <call>
   shirudo backend node put <ak-name> --group <group> <call>
   shirudo backend build put <version-id> [--note <text>] <call>
   shirudo backend machine put <ek-name> --node-id <name> <call>
   shirudo backend aws-account put <account-id> --role <name> --region <region>...
                                   [--image-id <ami-id>]... [--tag <key>=<value>]...
                                   <call>
   shirudo backend (tree | group | node | build | machine | aws-account)
                   (get | delete) <name> <call>
   shirudo backend (tree | group | node | build | machine | aws-account) list
                   [--after <name>] [--limit <n>] <call>
   shirudo backend tenant token --output <path> <call>
   shirudo backend tenant (get | retire) <digest> <call>
   shirudo backend tenant list [--after <digest>] [--limit <n>] <call>
   shirudo backend upatch put <id> --reference <ref> --manifest-digest <digest>
                              [--fixes <advisory>]... [--selector <json>]
                              [--description <text>] <call>
   shirudo backend upatch (get | delete) <id> [--version <version>] <call>
   shirudo backend upatch certificate --output <cert.der> <call>
   shirudo backend upatch list [--after <id>/<version>] [--limit <n>] <call>
   shirudo backend publication put <tree-id> [--accept-from <tree-id>]...
                                   [--merge-from <tree-id>]... <call>
   shirudo backend publication (get | delete) <tree-id> <call>
   shirudo backend publication list [--after <name>] [--limit <n>] <call>
   shirudo backend publication add <tree-id> <id> [--version <version>] <call>
   shirudo backend publication remove <tree-id> <id> <call>
   shirudo backend sbom put <image-id> <image-version> --sbom <path>
                            [--root <hex>] [--built-at <time>] <call>
   shirudo backend sbom (get | delete) <image-id> <image-version>
                                       [--root <hex>] <call>
   shirudo backend sbom findings <image-id> <image-version> [--root <hex>]
                                 [--after <next>] [--limit <n>] <call>
   shirudo backend sbom list [--after <next>] [--limit <n>] <call>
   shirudo backend issuer (init | jwks) --key <issuer.pem>
   shirudo backend login --client-id <id> --issuer <url> [--scope <scopes>]
                         [--tenant <tenant>] [--tree <url>] [--upatch <url>]
                         [--sbom <url>] [--ca <path>] [--issuer-ca <path>]
   shirudo backend login --key <issuer.pem> --issuer <name> --tenant <tenant>
                         --operator <name> [--tree <url>] [--upatch <url>]
                         [--sbom <url>] [--tree-audience <name>]
                         [--upatch-audience <name>] [--sbom-audience <name>]
                         [--ttl <seconds>] [--ca <path>]
   shirudo backend login
   shirudo backend status
   shirudo backend logout
   shirudo backend session <call>
   shirudo backend health --service <url> [--ca <path>]

``<call>`` is ``--service <url> --token-file <path> [--ca <path>]``,
and may be left out once ``shirudo backend login`` has written a
session.
Every option takes its value after ``=`` or as the next argument.

Description
-----------

``shirudo backend`` is a client and nothing more: what a call may do is
decided by the service from the token the call shows it. It keeps no
state but the session file of ``login``, and reads no key but the one
``issuer`` and ``login --key`` are given. It runs in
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
at most 10 seconds for the connection and 30 seconds for the reply, and
5 minutes for the reply of ``publication put``, ``delete``, ``add`` and
``remove``, which the service publishes for before it answers.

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
each of the four services answers with ``ok`` and without a token.

``session`` asks the tree service, the upatch service or the SBOM
service who a token
speaks for, with ``GET /v1/session``: the answer names the token's
tenant and operator, the service's audience and when the token expires
(:ref:`tree-service-session`). Run it to learn whether a token is good
at a service before a call that changes a record. Each service takes
the tokens of its own audience, so a token good at one is status 401 at
the other.

Your own issuer
~~~~~~~~~~~~~~~

The services make no tokens: an issuer signs them, and each service
holds the issuer's public keys in the file its policy names in
``tokens.keys_file``. Where one operator runs the backend and has no
identity provider, ``issuer`` makes that operator the issuer. A site
with a provider needs none of this section: see
:ref:`cli-backend-login-provider`.

``issuer init`` makes an Ed25519 key and writes it in PEM to the new
file ``--key`` names, which only its owner can read and write. It
leaves a file of that name as it is. ``issuer jwks`` prints the JWK set
of the key's public half, the content of a service's key file. The
``kid`` of the key is the first 16 hex digits of the SHA-256 of the
public key, so a key has the same name wherever it is read.

Whoever reads the key file can sign a token for any tenant and any
operator name, for as long as its public key is in a service's key
file. Keep it on the host of the one operator who uses it, away from
the user the services run as. A site with several operators uses an
identity provider instead, so that nobody holds the signing key.

Logging in
~~~~~~~~~~

``login`` gets a token for each service that ``--tree``, ``--upatch``
and ``--sbom`` name, in one of two ways: ``--client-id`` asks an identity
provider for it, and ``--key`` signs it with the key of your own
issuer. Either way it then asks each service for the session of its
token, with ``GET /v1/session``, and writes the session file once every
service has taken its token. A service that refuses leaves the session
file as it was. ``login`` prints where the session file is, who the
session speaks for and when each token expires, never a token.

.. _cli-backend-login-provider:

With an identity provider
^^^^^^^^^^^^^^^^^^^^^^^^^

``login --client-id <id> --issuer <url>`` runs the OAuth 2.0 device
authorization grant (RFC 8628) with the OpenID Connect provider at
``<url>``. It reads the provider's configuration from
``<url>/.well-known/openid-configuration``, asks for a device code as
the client ``<id>``, and prints an address and a code on standard
error:

.. code-block:: none

   backend login: to log in, open https://id.example.com/device?user_code=WDJB-MJHT in a browser, or open https://id.example.com/device and enter the code WDJB-MJHT

Open the address in a browser on any device and approve. ``login``
asks the provider every few seconds, as often as the provider allows,
until you have approved, refused, or let the code expire, and for half
an hour at most. No password and no client secret passes through
``shirudo``: the client is a public one.

The provider's access token goes to every service named, so each
service's ``tokens.audience`` must be among the audiences of that one
token. ``login`` does not read the token: the tenant, the operator and
the expiry it prints and keeps are what the services answer, and it
refuses a token from which two services read different ones.
:doc:`/operate/backend/login-provider` says what the provider and the
services need for this.

With a tree service in the session, ``login`` first logs the account in
there, with ``POST /v1/login``. A tree service that makes tenants makes
one for an account that has none, and ``login`` says so:

.. code-block:: none

   backend login: the tree service made a tenant for the account

Where the services take an account's tenants from their own table and
not from the token, an account with one tenant acts in it. An account
with several names the one to act in with ``--tenant``, and ``login``
without it fails and says so. The session keeps the tenant the
services answered, and every later command under the session names it
to the service in the header ``Shirudo-Tenant``. To act in another of
your tenants, log in again with ``--tenant``. A service refuses a
tenant the account is no member of, so the option chooses among your
tenants and gives you none.

Where the provider gives a refresh token, the session keeps it, and a
command that finds the session's token expired, or within a minute of
it, asks the provider for the next one before its call, checks it with
the services and rewrites the session file. You log in again only when
the provider takes the refresh token no longer: ``login`` without
options then prints a new address and code. ``--scope`` names the
scopes to ask for; many providers give a refresh token only for
``offline_access``.

The provider's configuration, its two endpoints and the addresses it
gives for the browser must be ``https`` URLs, and the configuration
must name ``--issuer`` as its issuer, byte for byte. ``--issuer-ca``
names a certificate to trust for the provider besides the system's. The
connection is TLS 1.3 with the hybrid key exchange, as every connection
of ``shirudo``: a provider that offers only a classical group has to be
named in ``tls.classical_hosts``.

With your own issuer
^^^^^^^^^^^^^^^^^^^^

``login --key`` signs a token with the issuer's key for each service,
for the tenant, the operator name and the issuer of the options.

A token lasts ``--ttl`` seconds, an hour unless given, and no longer
than the service's ``tokens.max_lifetime_s``. ``login`` without options
logs in again as the session file says: with the same key, for the
same services, for tokens that last as long from now. Run it when the
tokens have expired. No other command signs a token, so the key is read
only when you run ``login``.

The issuer of ``--issuer`` and the audiences are the ``tokens.issuer``
and ``tokens.audience`` of each service's policy. A service answers a
token for another issuer or audience, a token of a key it does not
hold, and a token from a host whose clock is more than
``tokens.leeway_s`` ahead of its own, with status 401 alike.

The session file is ``backend-session.json`` in the directory
``shirudo`` under ``$XDG_CONFIG_HOME``, or under ``$HOME/.config``
where that is not set; ``SHIRUDO_BACKEND_SESSION`` names another file.
``login`` makes it with mode ``0600`` and refuses one that somebody
else owns or can read. It holds the tokens, the address and the ``--ca``
of each service, and what ``login`` needs to get the next tokens: the
path of the key with the other options of ``login --key``, never the
key, or the provider, the client and the refresh token of ``login
--client-id``. Whoever reads the file acts as the operator until the
tokens expire, and with a refresh token until the provider ends it. It is the one file the operator's commands
keep without being told where: remove it to end the session.

``status`` prints what ``login`` printed, from the session file: the
file, the issuer, the tenant and the operator of its tokens, and each
service with its address and the time its token expires, in UTC. It
asks no service, so it does not say whether a service still takes a
token: ``session`` does. ``logout`` removes the session file, and is
done when there is none. The services keep no session, so a copy of a
token that was in the file is good until it expires, and ``logout``
tells the provider nothing: end a refresh token that may have been
copied at the provider.

Calls from the session
~~~~~~~~~~~~~~~~~~~~~~

A command without ``--service`` goes to the service of the session
that has its records: ``tree``, ``group``, ``node`` and ``tenant`` to
the tree service, ``upatch`` and ``publication`` to the upatch service, ``sbom``
to the SBOM service. It sends
the session's token for that service and trusts the ``--ca`` given to
``login``. ``session`` and ``health`` are calls of every service, so
they take the name of one: ``--service tree``, ``--service upatch`` or
``--service sbom``.

``--token-file`` and ``--ca`` take the place of the session's. A
``--service`` with a URL is a call outside the session: it needs its
own ``--token-file``, and no token of the session goes to an address
``login`` did not check it with.

A command does not sign a token. With a session of ``login --key``,
or once the provider refuses the refresh token, a command whose token
has expired says so and makes no call: run ``shirudo backend login``. With no session file, a command takes ``--service``
and ``--token-file`` as before.

Tree service
~~~~~~~~~~~~

``tree``, ``group``, ``node``, ``build``, ``machine`` and
``aws-account`` are the
operator API of the tree service
(:doc:`/reference/formats/tree-service`), on the address
of its ``--admin-listen``. A tree record says where a tree is
published, a group names the tree its nodes follow, a node is in one
group, a build is one the tenant's nodes may run, a machine is one
the tenant claims, and an AWS account is one the tenant registers. All
six belong to the tenant the token names.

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
   * - ``build put <version-id>``
     - ``PUT /v1/builds/<version-id>`` with the ``note`` of ``--note``,
       when it is given
   * - ``machine put <ek-name>``
     - ``PUT /v1/machines/<ek-name>`` with the ``node_id`` of
       ``--node-id``
   * - ``aws-account put <account-id>``
     - ``PUT /v1/aws-accounts/<account-id>`` with the ``role`` of
       ``--role``, the ``regions`` of each ``--region``, the
       ``image_ids`` of each ``--image-id`` and the ``require_tags`` of
       each ``--tag``, the last two when they are given
   * - ``tree get``, ``group get``, ``node get``, ``build get``,
       ``machine get``, ``aws-account get``
     - ``GET`` of the record's path. ``node get`` also prints how the
       key enrolled, and answers for a key that enrolled into the
       tenant and is in no group, with ``"group":null``
   * - ``tree delete``, ``group delete``, ``node delete``, ``build
       delete``, ``machine delete``, ``aws-account delete``
     - ``DELETE`` of the record's path. Prints the record that was
       deleted.
   * - ``tree list``, ``group list``, ``node list``, ``build list``,
       ``machine list``, ``aws-account list``
     - ``GET /v1/trees``, ``/v1/groups``, ``/v1/nodes``,
       ``/v1/builds``, ``/v1/machines`` or ``/v1/aws-accounts``

A ``put`` stores the record in place of the one of that name. A list
holds as many entries as the service's policy allows. When the tenant
has more, the answer has a ``next`` member: pass it to ``--after`` for
the entries that follow. ``--limit`` asks for fewer entries; the
service answers a larger number with as many as its policy allows.

A build is named by its ``version_id``, which ``shirudo version
--version-id`` prints on a target and a node reports in every
keepalive. The backend reports a node as unhealthy, in check 3 of its
node status (:doc:`/operate/backend/status`), while its build is not
one its tenant allows here or the backend's operator allows to every
tenant (:doc:`/operate/backend/maintain`). Allow the build of a
release before the nodes upgrade to it, and delete the one they left
once none reports it.

A machine is named by the name of its TPM's endorsement key: ``000c``
and 96 lowercase hex digits for the P-384 key, or ``000b`` and 64 for
the RSA key of a TPM that has a certificate for no other. Take the name
from your records of the machine. A claim says nothing about the machine itself, and is the
tenant's own: what another tenant claims is neither shown nor in the
way.

An AWS account is named by its ID, 12 digits. ``aws-account put`` says
which IAM role of the account the enrollment service assumes, the
regions it looks for an instance in, in the order given, and what an
instance must be: one of the AMIs of ``--image-id``, any when there is
none, with every tag of ``--tag``. A tag is ``<key>=<value>``, cut at
the first ``=``, and its value may be empty. The answer has the two
values the role's trust policy must name: ``principal``, where the
service's policy sets one, and ``external_id``, ``shirudo:`` and the
tenant's name. A registration is the tenant's own, as a claim is.

``tenant`` is for the tenant tokens of the same service. A tenant token
is the secret every node of a tenant sends: when it enrolls, when it
asks the tree service for its tree and with its telemetry. It is 22 to
256 characters that say nothing of the tenant, and the service keeps
its SHA-256 beside the tenant, never the token. The tenant is the one
the operator's token names, so an operator makes tokens for no other.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Command
     - Call
   * - ``tenant token``
     - ``POST /v1/tenant-tokens``. The service makes a token and
       answers with it once. The command writes it to the new file of
       ``--output``, with mode ``0600``, and prints the file and the
       token's digest, not the token.
   * - ``tenant list``
     - ``GET /v1/tenant-tokens``: the digest of each token of the
       tenant, with ``source``, which is ``operator`` for a token made
       here and ``policy`` for one of the enrollment service's policy,
       and the operator who made it.
   * - ``tenant get <digest>``
     - ``GET /v1/tenant-tokens/<digest>``
   * - ``tenant retire <digest>``
     - ``DELETE /v1/tenant-tokens/<digest>``. A node that sends the
       token is from then on a node without one. The service refuses a
       token of the policy, with status 409: take it out of the policy
       (:doc:`/operate/backend/tenants-put`).

Put the file ``tenant token`` wrote into the config image of the
tenant's nodes and name it with ``tenant.token_file``
(:doc:`/reference/configuration`):

.. code-block:: console

   operator$ shirudo backend tenant token --output config/etc/shirudo/tenant-token
   Token file:            config/etc/shirudo/tenant-token
   Token digest:          4e5d0d1c...

The command creates the file before it calls the service and refuses a
file that is there already, which may hold the only copy of a token:
the service cannot give a token a second time. A token that is lost is
retired and made again. When the service made a token that the command
could not read from the reply or write to the file, the message names
the digest to retire, and the file is removed. ``--output -`` writes the token to standard
output and prints nothing else. A token alone enrolls no node: the
enrollment service also requires the node's account or endorsement key
to be one its policy gives the tenant
(:doc:`/operate/backend/enroll-server`).

Upatch service
~~~~~~~~~~~~~~

``upatch`` and ``publication`` are the API of the upatch service
(:doc:`/reference/formats/upatch-service`). ``upatch`` keeps the
tenant's catalog, the upatches it has pushed to a registry, and
``publication`` has the service publish a tree and add upatches of the
catalog to it.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Command
     - Call
   * - ``upatch put <id>``
     - ``PUT /v1/upatches/<id>`` with a upatch record of the options.
       The version is the tag of ``--reference``.
   * - ``upatch get <id>``
     - ``GET /v1/upatches/<id>``, with ``?version=<version>`` for
       ``--version``. Without it, the version put last.
   * - ``upatch delete <id>``
     - ``DELETE /v1/upatches/<id>``, with ``?version=<version>`` for
       ``--version``. Without it, the one version the upatch has.
   * - ``upatch list``
     - ``GET /v1/upatches``. Each version is an entry, and ``--after``
       takes the ``<id>/<version>`` of an answer's ``next``.
   * - ``upatch certificate``
     - ``GET /v1/certificate``. The command writes the certificate the
       service signs the tenant's trees under to the new file of
       ``--output``, in DER, and prints the file and the certificate's
       SHA-256, not the service's document.
   * - ``publication put <tree-id>``
     - ``PUT /v1/publications/<tree-id>`` with the ``accepts`` of
       ``--accept-from`` and the ``merge_from`` of ``--merge-from``.
       Publishes the tree's first generation, or runs the merge of a
       merged tree again.
   * - ``publication get <tree-id>``
     - ``GET /v1/publications/<tree-id>``
   * - ``publication delete <tree-id>``
     - ``DELETE /v1/publications/<tree-id>``. The service forgets the
       tree; what the registry holds stays.
   * - ``publication list``
     - ``GET /v1/publications``
   * - ``publication add <tree-id> <id>``
     - ``PUT /v1/publications/<tree-id>/upatches/<id>``, with the
       ``version`` of ``--version``. Prints the change.
   * - ``publication remove <tree-id> <id>``
     - ``DELETE /v1/publications/<tree-id>/upatches/<id>``. Prints the
       change.

``--selector`` takes the selector as one JSON object, which the command
checks and sends without white space. ``upatch put`` covers one upatch
whose reference and digest you have; :src:`tools/put-shields` pushes
every package of a checkout and puts each of its upatches with the
selector of its Beefile.

SBOM service
~~~~~~~~~~~~

``sbom`` is the API of the SBOM service
(:doc:`/reference/formats/sbom-service`): the SBOM of each image the
tenant's nodes run, and the vulnerabilities the backend's scan found in
it. An image is named by its ``<image-id>`` and ``<image-version>``,
the ``IMAGE_ID`` and ``IMAGE_VERSION`` a node reports, and by the
dm-verity root of ``--root`` when it was built with one.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Command
     - Call
   * - ``sbom put <image-id> <image-version>``
     - ``PUT /v1/sboms/<image-id>/<image-version>`` with the file of
       ``--sbom`` as its body, unchanged. An image is stored once: the
       same SBOM again changes nothing, and the service refuses another
       with status 409. The record printed is ``pending`` until the
       next scan.
   * - ``sbom get <image-id> <image-version>``
     - ``GET /v1/sboms/<image-id>/<image-version>``
   * - ``sbom delete <image-id> <image-version>``
     - ``DELETE /v1/sboms/<image-id>/<image-version>``. The SBOM leaves
       the store and the record the tables. Prints the record as it
       was.
   * - ``sbom findings <image-id> <image-version>``
     - ``GET /v1/sboms/<image-id>/<image-version>/findings``: what the
       newest scan found. An image no scan has read has none.
   * - ``sbom list``
     - ``GET /v1/sboms``

``--root`` and ``--built-at`` go in the query string, as ``root`` and
``built_at``. ``put`` reads an SBOM of at most 64 MiB; the service's
policy sets what it takes. ``put`` and ``delete`` wait up to 300
seconds for the answer, as the service changes its store before it
gives one. A list or the findings cut at the limit has a ``next``,
which ``--after`` takes as it is.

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
     - the service of the session that has the command's records
     - The service to call, as ``https://<host>[:<port>]`` without a
       path, or ``tree``, ``upatch`` or ``sbom`` for that service of
       the session. Required without a session, and for ``session`` and
       ``health``.
   * - ``--ca <path>``
     - the session's, or none
     - A PEM certificate to trust besides the system's authorities.
   * - ``--token-file <path>``
     - the session's token
     - The file that holds the operator's token. Required with a
       ``--service`` that is a URL, but for ``health``.
   * - ``--key <issuer.pem>``
     - required
     - ``issuer`` and ``login``: the file of the issuer's private key,
       with which ``login`` signs the tokens itself.
       ``issuer jwks`` and ``login`` refuse a file anyone but its owner
       can read or write. ``login`` without options takes the key the
       session file names.
   * - ``--client-id <id>``
     - none
     - ``login``: ask the identity provider of ``--issuer`` for the
       token, as this public client. Not with ``--key``.
   * - ``--issuer <name>``
     - required with ``--key`` and ``--client-id``
     - ``login``: the ``iss`` of the tokens, the ``tokens.issuer`` of
       the services' policies. With ``--client-id`` the provider's
       ``https`` URL, of at most 511 bytes.
   * - ``--scope <scopes>``
     - none
     - ``login --client-id``: the scopes to ask the provider for,
       separated by spaces.
   * - ``--issuer-ca <path>``
     - none
     - ``login --client-id``: a PEM certificate to trust for the
       provider besides the system's authorities.
   * - ``--tenant <tenant>``
     - required with ``--key``
     - ``login --key``: the tenant the tokens name. ``login
       --client-id``: the tenant to act in, for an account that has
       several.
   * - ``--operator <name>``
     - required with ``--key``
     - ``login --key``: the ``sub`` of the tokens, the name the
       services record with every change.
   * - ``--tree <url>``, ``--upatch <url>``, ``--sbom <url>``
     - one of them required with ``--key`` and ``--client-id``
     - ``login``: the operator API of the tree service, the upatch
       service and the SBOM service, each as
       ``https://<host>[:<port>]`` without a path.
   * - ``--tree-audience <name>``, ``--upatch-audience <name>``,
       ``--sbom-audience <name>``
     - ``shirudo-tree``, ``shirudo-upatch``, ``shirudo-sbom``
     - ``login --key``: the ``aud`` of the token for each service, the
       ``tokens.audience`` of its policy.
   * - ``--ttl <seconds>``
     - 3600
     - ``login --key``: how long the tokens last, 1 to 86400.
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
   * - ``--node-id <name>``
     - required
     - ``machine put``: what you call the machine, at most 255 bytes
       without a control character.
   * - ``--role <name>``
     - required
     - ``aws-account put``: the IAM role in the account that the
       enrollment service assumes: its name, never its ARN, 1 to 64
       characters.
   * - ``--region <region>``
     - required
     - ``aws-account put``: a region to look for an instance in. Give
       it once for each, in the order to try them, at most 16.
   * - ``--image-id <ami-id>``
     - any AMI
     - ``aws-account put``: an AMI an instance may run. Give it once
       for each, at most 32.
   * - ``--tag <key>=<value>``
     - none
     - ``aws-account put``: a tag an instance must carry, with a key of
       1 to 128 bytes. Give it once for each, at most 8.
   * - ``--note <text>``
     - none
     - ``build put``: what the build is, at most 256 bytes without a
       control character: a release, a ticket.
   * - ``--reference <ref>``
     - required
     - ``upatch put``: where the package is published,
       ``oci://<registry>/<repository>:<version>``, as ``shirudo bpm
       push`` printed it.
   * - ``--manifest-digest <digest>``
     - required
     - ``upatch put``: the digest of the package's manifest,
       ``sha256:`` and 64 hex digits.
   * - ``--fixes <advisory>``
     - none
     - ``upatch put``: an advisory the upatch fixes. Give it once for
       each, at most 16 times.
   * - ``--selector <json>``
     - ``{}``
     - ``upatch put``: the nodes the upatch is for, a JSON object.
   * - ``--description <text>``
     - empty
     - ``upatch put``: what the upatch does, at most 1024 bytes.
   * - ``--version <version>``
     - the version put last
     - ``upatch get``, ``upatch delete`` and ``publication add``: the
       version of the upatch. ``upatch delete`` without it deletes the
       one version a upatch has.
   * - ``--accept-from <tree-id>``
     - none
     - ``publication put``: a tree whose nodes may leave it for this
       one. Give it once for each, at most 16 times.
   * - ``--merge-from <tree-id>``
     - none
     - ``publication put``: a tree of the tenant this one takes its
       operations from, which makes it a merged tree. Give it once for
       each, at most 16 times.
   * - ``--after <name>``
     - none
     - ``list``: answer with the entries whose name sorts after this
       one. ``upatch list`` takes ``<id>/<version>``. ``sbom list`` and
       ``sbom findings`` take the ``next`` of the answer before, and
       ``tenant list`` a digest.
   * - ``--output <path>``, ``-o``
     - required
     - ``tenant token``: the new file the token goes to, or ``-`` for
       standard output. ``upatch certificate``: the new file the
       certificate goes to, in DER.
   * - ``--sbom <path>``
     - required
     - ``sbom put``: the CycloneDX JSON SBOM of the image.
   * - ``--root <hex>``
     - none
     - ``sbom``: the dm-verity root of the image, 64 lowercase hex
       digits. Without it, the image built without one.
   * - ``--built-at <time>``
     - the service's clock
     - ``sbom put``: when the image was built, as
       ``YYYY-MM-DDThh:mm:ssZ``.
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
       ``tenant token``: the service made a token and it was written.
       ``upatch certificate``: the certificate was written.
       ``issuer``: the key or the key set was written. ``login``:
       every service took its token and the session file was written.
       ``status``: the session was printed. ``logout``: no session file
       is left.
   * - 1
     - The service refused the call, gave no reply or a reply that is
       too large, or the answer could not be written. ``tenant
       token``: the file of ``--output`` is there already or cannot be
       created, or the reply holds no token. The session has
       no such service, its token expired, or its file cannot be read.
       ``issuer``: the key file exists already, cannot be written, or
       is not an Ed25519 key that its owner alone reads. ``login``: a
       service did not take its token or gave no reply, the key or the
       session file could not be read or written, or there is no
       session to log in again from. ``status``: there is no session,
       or its file cannot be read. ``logout``: the session file cannot
       be removed.
   * - 2
     - A usage error: ``--service``, ``--token-file`` or an option a
       ``put`` requires missing, an unknown subcommand or option, an
       option given twice, a value missing, a name that cannot stand in
       a path, a ``--limit`` out of range, a ``--selector`` that is not
       one JSON object, a ``--tag`` that is not ``<key>=<value>``, an
       option given more often than it may be, or an argument too many.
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

Ask it who a token speaks for, and until when:

.. code-block:: console

   operator$ shirudo backend session --service https://127.0.0.1:8445 \
                 --ca backend-ca.pem --token-file operator.token
   {"schema":"shirudo.session/1","tenant":"acme","operator":"alice@example.com","audience":"shirudo-tree","expires":1796688000}

Make an issuer's key and the key file of the services:

.. code-block:: console

   operator$ shirudo backend issuer init --key issuer.pem
   operator$ shirudo backend issuer jwks --key issuer.pem
   {"keys":[{"kty":"OKP","crv":"Ed25519","kid":"695021fe3db6c041","x":"PcJoFkTavTXS6VD49n45x23vt04T1AHunaQPZUNoWsc"}]}

Log in to both services of a local stack as their one operator, then
again an hour later:

.. code-block:: console

   operator$ shirudo backend login --key issuer.pem --issuer backend.example.com \
                 --tenant acme --operator alice --ca backend-ca.pem \
                 --tree https://127.0.0.1:8445 --upatch https://127.0.0.1:8446
   operator$ shirudo backend login

Log in to both services with the site's identity provider, approving
in a browser:

.. code-block:: console

   operator$ shirudo backend login --client-id shirudo-cli \
                 --issuer https://id.example.com/realms/ops --scope offline_access \
                 --tree https://trees.example.com:8445 \
                 --upatch https://upatches.example.com:8446

List the tenant's trees from the session, and ask the upatch service
whose session it is:

.. code-block:: console

   operator$ shirudo backend tree list
   operator$ shirudo backend session --service upatch

Store a tree, a group on it and a node in the group:

.. code-block:: console

   operator$ shirudo backend tree put fleet-base --endpoint oci://registry.example.com/shirudo/fleet-base --reference stable --service https://127.0.0.1:8445 --ca backend-ca.pem --token-file operator.token
   {"schema":"shirudo.tree.record/1","tree_id":"fleet-base","endpoint":"oci://registry.example.com/shirudo/fleet-base","reference":"stable"}
   operator$ shirudo backend group put prod --tree fleet-base --service https://127.0.0.1:8445 --ca backend-ca.pem --token-file operator.token
   {"schema":"shirudo.tree.group/1","group":"prod","tree_id":"fleet-base"}
   operator$ shirudo backend node put <ak-name> --group prod --service https://127.0.0.1:8445 --ca backend-ca.pem --token-file operator.token
   {"schema":"shirudo.tree.node/1","ak_name":"000b...","group":"prod"}

Allow the build a target runs to the nodes of the tenant. On the
target, ``shirudo version --version-id`` prints it:

.. code-block:: console

   operator$ shirudo backend build put 99f19dcbd4dcd1986b03f31d2748ae458e5136d7ed40444593c766ce499d587e --note 'shirudo 2026.11' --service https://127.0.0.1:8445 --ca backend-ca.pem --token-file operator.token
   {"schema":"shirudo.tree.build/1","version_id":"99f19dcbd4dcd1986b03f31d2748ae458e5136d7ed40444593c766ce499d587e","note":"shirudo 2026.11"}

Read the groups 20 at a time:

.. code-block:: console

   operator$ shirudo backend group list --limit 20 --service https://127.0.0.1:8445 --ca backend-ca.pem --token-file operator.token
   {"schema":"shirudo.tree.groups/1","groups":[...],"next":"prod"}
   operator$ shirudo backend group list --limit 20 --after prod --service https://127.0.0.1:8445 --ca backend-ca.pem --token-file operator.token

Put a upatch in the catalog, publish a tree and add the upatch to it:

.. code-block:: console

   operator$ shirudo backend upatch put xfs-fix --reference oci://registry.example.com/acme/xfs-fix:1.0.0 --manifest-digest sha256:65fc... --fixes CVE-2026-63984 --service https://127.0.0.1:8446 --ca backend-ca.pem --token-file operator.token
   operator$ shirudo backend publication put qa-observe --service https://127.0.0.1:8446 --ca backend-ca.pem --token-file operator.token
   operator$ shirudo backend publication add qa-observe xfs-fix --service https://127.0.0.1:8446 --ca backend-ca.pem --token-file operator.token
   {"schema":"shirudo.upatch.change/1","tree_id":"qa-observe","upatch":"xfs-fix","version":"1.0.0","op":"add","seq":1,"generation":2,"manifest_digest":"sha256:41c7..."}

A refusal names the status the service answered with:

.. code-block:: console

   operator$ shirudo backend tree delete fleet-base --service https://127.0.0.1:8445 --ca backend-ca.pem --token-file operator.token
   backend tree delete: the service refused the call with status 409: ...

Related
-------

- :doc:`shirudo`
- :doc:`/reference/formats/tree-service`
- :doc:`/reference/formats/upatch-service`
- :doc:`/reference/formats/sbom-service`
- :doc:`/operate/backend/tree-server`
- :doc:`/operate/backend/upatch-server`
- :doc:`/operate/backend/sbom-server`
- :doc:`/operate/backend/enroll-server`

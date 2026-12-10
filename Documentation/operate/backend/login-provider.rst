..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Log in with an identity provider
================================

The tree service, the upatch service and the SBOM service take a token
from an issuer their policies name (:doc:`tree-server`,
:doc:`upatch-server`, :doc:`sbom-server`). Where
several operators use the backend, that issuer is the site's OpenID
Connect provider, and ``shirudo backend login --client-id`` gets each
operator's token from it by the OAuth 2.0 device authorization grant
(RFC 8628): the operator approves in a browser, and nobody holds a key
that signs tokens. This page says what the provider and the services
need for that. An operator who runs the backend alone can be their own
issuer instead (:doc:`/reference/cli/backend`).

What the provider must issue
----------------------------

Register ``shirudo`` at the provider as a public client, one without a
secret, with the device authorization grant allowed. Its access tokens
must be JWTs the services accept:

- Signed with Ed25519 (``EdDSA``) or ECDSA over P-256 (``ES256``). The
  services take no ``RS256`` token, which is what many providers sign
  with until told otherwise.
- ``iss`` is the provider's issuer URL, the value ``login`` takes as
  ``--issuer``.
- ``aud`` holds the ``tokens.audience`` of every service the operator
  logs in to. ``login`` sends one access token to every service it
  names, so either give their policies the same audience or have the
  provider put each audience in the token.
- ``sub`` is the operator's name, as the services record it with every
  change. Some providers put an opaque identifier there, Dex among
  them: name the claim that has the name you want to read in
  ``shirudo.tree_changes``, ``email`` for one, as
  ``tokens.operator_claim`` in each service's policy, map the name to
  ``sub`` at the provider, or accept the identifier.
- ``tenant`` is the tenant the operator works in. No standard claim
  carries it: add it with a claim mapper from a group or an attribute of
  the user. Whoever the provider gives a tenant's name can change that
  tenant's records. A provider that cannot add a claim, Dex for one,
  leaves it out: set ``tokens.tenant_from`` to ``members`` in each
  service's policy, and the services take an account's tenants from
  ``shirudo.tenant_members`` (:doc:`tree-server`, "Make a tenant at
  the first login").
- ``iat`` and ``exp`` are there, and ``exp`` is at most the services'
  ``tokens.max_lifetime_s`` after ``iat``. A token is at most 4096
  bytes.

For a session that outlasts one access token, allow the client refresh
tokens, which many providers give only for the scope ``offline_access``
(``login --scope offline_access``). The lifetime of the refresh token
is then how long an operator works without approving again, and ending
it at the provider is how you end a session: the services have no list
of revoked tokens, so an access token already issued is good until it
expires.

What the services need
----------------------

In each service's policy, ``tokens.issuer`` is the provider's issuer
URL and ``tokens.audience`` an audience of its tokens. Keep
``tokens.max_lifetime_s`` no shorter than the lifetime of the
provider's access tokens, or the services answer every token with
status 401.

Name the ``jwks_uri`` of the provider's configuration as
``tokens.keys_url`` in each service's policy. The services fetch the
provider's public keys from there, at start and as the provider changes
them, and take the Ed25519 and P-256 keys of the set
(:doc:`tree-server`, "Issue tokens"):

.. code-block:: console

   operator$ curl -s https://id.example.com/realms/ops/.well-known/openid-configuration

.. code-block:: json

   {"tokens": {"issuer": "https://id.example.com/realms/ops",
               "audience": "shirudo-tree",
               "keys_url": "https://id.example.com/realms/ops/protocol/openid-connect/certs"}}

A service that must not reach the provider reads the keys from
``tokens.keys_file`` instead: copy the set into that file, leave out any
key that is neither Ed25519 nor P-256, and restart the service whenever
the provider rotates its keys, before the old key signs its last token.

Log in
------

.. code-block:: console

   operator$ shirudo backend login --client-id shirudo-cli \
                 --issuer https://id.example.com/realms/ops --scope offline_access \
                 --tree https://trees.example.com:8445 \
                 --upatch https://upatches.example.com:8446
   backend login: to log in, open https://id.example.com/realms/ops/device?user_code=WDJB-MJHT in a browser, or open https://id.example.com/realms/ops/device and enter the code WDJB-MJHT

Open the address, sign in to the provider and approve. ``login`` then
asks each service whose session the token is, prints the tenant and the
operator the services read from it, and keeps the session. From there
the commands need no option for the service or the token:

.. code-block:: console

   operator$ shirudo backend tree list
   operator$ shirudo backend status

Sign up with Dex and a GitHub account
-------------------------------------

Dex signs tokens that name an account and cannot add a ``tenant``
claim. With it, the tree service makes each account a tenant at its
first login, and the services take the tenant of a call from
``shirudo.tenant_members``. Anyone who can log in to Dex then gets a
tenant: restrict the connector, to the members of a GitHub
organization for one, if that is not what you want.

Have Dex sign with ES256, register ``shirudo`` as a public client that
may use the device flow, and connect GitHub. This is Dex 2.46:

.. code-block:: yaml

   issuer: https://id.example.com/dex
   signer:
     type: local
     config:
       algorithm: ES256
       keysRotationPeriod: 6h
   expiry:
     idTokens: 1h
   oauth2:
     skipApprovalScreen: true
   staticClients:
     - id: shirudo
       name: shirudo
       public: true
       redirectURIs:
         - /dex/device/callback
   connectors:
     - type: github
       id: github
       name: GitHub
       config:
         clientID: $GITHUB_CLIENT_ID
         clientSecret: $GITHUB_CLIENT_SECRET
         redirectURI: https://id.example.com/dex/callback

The redirect URI is the device flow's own callback, the path of the
issuer followed by ``/device/callback``; with another, Dex answers the
code a user enters with ``Unregistered redirect_uri``. Its tokens have
the client's ID as their audience, an identifier of Dex's own in
``sub`` and, for the scope ``federated:id``, the account
at the connector in ``federated_claims``. In the policy of each service:

.. code-block:: json

   {"tokens": {"issuer": "https://id.example.com/dex",
               "audience": "shirudo",
               "keys_url": "https://id.example.com/dex/keys",
               "operator_claim": "email",
               "tenant_from": "members"}}

and in the tree service's, which makes the tenants, also:

.. code-block:: json

   {"provision": {"enabled": true, "max_tenants": 1000}}

One audience for the three services means that a token for one is good
at the others, for the same account and its tenants.

Dex starts signing with a new key every ``keysRotationPeriod``, as soon
as it has made it. A service refuses the first token it sees under a
key it has not fetched, with ``unknown key`` in its log, and fetches the
keys because of it, so the same call works when repeated. Each service
does so once after a new key, unless its fetch every
``tokens.keys_refresh_s`` seconds came first.

``STACK_DEX=1 make stack-up`` runs this setup in the local stack, with
one account of Dex's own in place of GitHub, and ``GITHUB_DEX=1`` with
GitHub and an OAuth App of yours (:doc:`/contribute/testing/testing`).

.. code-block:: console

   operator$ shirudo backend login --client-id shirudo \
                 --issuer https://id.example.com/dex \
                 --scope 'openid email federated:id offline_access' \
                 --tree https://trees.example.com:8445 \
                 --sbom https://sboms.example.com:8447
   backend login: to log in, open https://id.example.com/dex/device?user_code=WDJB-MJHT in a browser, or open https://id.example.com/dex/device and enter the code WDJB-MJHT
   backend login: the tree service made a tenant for the account

The tenant is named after the connector and the account's ID there,
``github-583231``, and ``login`` prints it. An account that is a member
of several tenants names one with ``login --tenant <tenant>``, and logs
in again to act in another.

The upatch service serves such a tenant where its policy has
``provision`` (:doc:`upatch-server`): it makes the tenant a signing key
at the tenant's first call and signs the tenant's trees with it. Fetch
the certificate and make it a BPF signer of the config image of your
targets (:doc:`/operate/maintain/keys`):

.. code-block:: console

   operator$ shirudo backend upatch certificate --output cert.der
   Certificate file:      cert.der
   Certificate sha256:    9f2c1d7e...

To enroll your own machines through the enrollment service's ``tpm``
provider (:doc:`enroll-server`), make a tenant token for their image
and claim each machine by the name of its TPM's endorsement key:

.. code-block:: console

   operator$ shirudo backend tenant token --output config/etc/shirudo/tenant-token
   operator$ shirudo backend machine put <ek-name> --node-id rack3-node07

An EC2 instance has no endorsement certificate to claim by. Register
the AWS account your instances run in, with a role there that trusts
the backend, where the enrollment service's policy has ``aws_roles``
(:ref:`tree-server-aws-account`):

.. code-block:: console

   operator$ shirudo backend aws-account put <account-id> --role shirudo-enroll \
                 --region us-east-1

When it fails
-------------

.. list-table::
   :header-rows: 1
   :widths: 45 55

   * - ``login`` says
     - Look at
   * - ``the provider at <url> gave no reply: it did not answer, or its
       certificate is not trusted``
     - The URL, ``--issuer-ca`` for a provider behind a private
       authority, and TLS: ``shirudo`` connects with TLS 1.3 and a
       hybrid ML-KEM group only, so a provider that offers neither is
       named in ``tls.classical_hosts`` of ``shirudo.conf``
       (:doc:`/reference/configuration`).
   * - ``the configuration at <url> does not name <issuer> as its
       issuer with a device authorization endpoint and a token
       endpoint``
     - ``--issuer`` must be the provider's issuer byte for byte, with
       or without a trailing slash as the provider has it, and the
       provider must offer the device authorization grant.
   * - ``the service at <url> takes the token and gives the account no
       tenant to act in: give --tenant <tenant> where the account has
       several``
     - The service's ``tokens.tenant_from`` is ``members``. The account
       has several rows in ``shirudo.tenant_members``: name one with
       ``--tenant``. Or it has none: the tree service makes one at
       ``login`` only with ``provision.enabled``, and only from a token
       with ``federated_claims``, which Dex adds for the scope
       ``federated:id``.
   * - ``the service refused the call with status 403: not a member of
       the tenant``
     - ``--tenant`` names a tenant the account has no row for, or
       another than the token's ``tenant`` claim.
   * - ``the provider refused the client <id> a device code``
     - The client's name, and whether the grant is allowed for it.
   * - ``the service at <url> does not take the token``
     - The list above: the signature algorithm, ``iss``, ``aud``, the
       ``tenant`` claim, the key file and the token's lifetime. The
       service's log names the reason (:doc:`tree-server`). With
       ``unknown key`` there and ``tokens.keys_url`` in the policy, the
       provider made a key since the service's last fetch: run
       ``login`` again.
   * - ``the services do not read the same tenant and operator from
       the token``
     - The two addresses: one of them is not a service of this
       backend, as both read the same token.

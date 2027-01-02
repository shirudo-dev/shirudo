..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Provide enrollment and tree services
====================================

An enrollment service enrolls the attestation key of each target that
runs ``shirudo attest enroll``, and a tree service tells ``shirudo bpm
tree sync`` which upatch tree a target follows. With them, one config
image serves every target of a tenant. No target needs an operator to
enroll it, and no tree needs a config image that names it. shirudo
ships the targets' side of both exchanges and the operator commands a
service runs, but neither service. You build each as an HTTPS service
that keeps the contract on this page. :doc:`/reference/formats/enroll`
and :doc:`/reference/formats/tree-service` give every message, member
and limit.

What ships and what you build
-----------------------------

.. list-table::
   :header-rows: 1
   :widths: 55 45

   * - Part
     - Where it comes from
   * - ``shirudo attest enroll``, ``shirudo-enroll.service`` and ``bpm
       tree sync``, which ask the services
     - The target package
   * - ``shirudo attest challenge`` and ``shirudo attest verify``, which
       make and check a credential challenge
     - The operator package
   * - ``bpm tree create``, ``bpm tree append``, ``bpm tree merge`` and
       ``bpm tree show``, which publish and read the trees a service
       names
     - The operator package
   * - ``enroll-put``, ``tenants-put`` and ``tree-ingest``, and the
       tables ``shirudo.enrollments`` and ``shirudo.tree_ops`` they write
     - The example backend in ``tools/backend/`` of the source tree
       (:doc:`/operate/backend/index`)
   * - :src:`testing/helper/enroll-mock.py` and
       :src:`testing/helper/tree-mock.py`, services for tests that give
       every target the same answer
     - The source tree. No package installs them.
   * - The enrollment service, the tree service, the map from tenant
       tokens to tenants, the inventory of your machines and the record
       of which tree each target follows
     - You

Issue tenant tokens
-------------------

A tenant token is the secret both services know a target's tenant by. A
target reads its token from the file ``tenant.token_file`` names and
sends it to both services, and as ``Authorization: Bearer`` with its
OTLP exports. shirudo neither issues nor stores tokens: the example
backend holds tenant names alone, in ``shirudo.tenants``, and its
collector configuration does not check the token a keepalive carries.

1. Make a token for each tenant:

   .. code-block:: console

      operator$ openssl rand -base64 32

   The command prints 44 characters. A token is 22 to 256 characters
   of ``A-Z``, ``a-z``, ``0-9``, ``-``, ``.``, ``_``, ``~``, ``+``,
   ``/`` and ``=``.

2. Keep the map from each token to its tenant where both services read
   it, and keep it from anyone who should not act as the tenant.

3. Put the token into the source tree of the tenant's config image as
   ``etc/shirudo/tenant-token``, with mode ``0600``, and name it in the
   image's ``etc/shirudo/shirudo.conf``:

   .. code-block:: none

      tenant.token_file = /etc/shirudo/tenant-token

Every target that runs the image sends the token, and anyone who can
read the image can read it (:doc:`/reference/configuration`), so serve
the image to the tenant's targets only. A target sends the token of the
config image it runs. While you roll out an image with a new token,
your services receive both tokens, and each target that gets the new
token enrolls again.

Connect the targets
-------------------

A target reaches each service over HTTPS with TLS 1.3 and follows no
redirect. The service's certificate must name the host of the URL the
target asks, as a DNS name or an IP address, and chain to the authority
the config image names or to one of the system's. The enrollment
service's authority is ``enroll.ca_file`` of ``shirudo.conf``, and the
tree service's is ``ca_file`` of ``upatch-tree.conf``. With a config
image active, both name a PEM file in the image.

The target offers the hybrid key exchanges ``SecP384r1MLKEM1024``,
``X25519MLKEM768`` and ``SecP256r1MLKEM768`` and no other, so the
service must accept one of them. A server on OpenSSL 3.5 with its
default groups accepts ``X25519MLKEM768``. The mocks take OpenSSL's
defaults through Python's ``ssl`` module and negotiate it when Python
is built with OpenSSL 3.5. To check a service from the operator host,
run OpenSSL 3.5's client with the target's groups:

.. code-block:: console

   operator$ openssl s_client -connect <service-host>:<port> -tls1_3 \
       -groups SecP384r1MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768 \
       -CAfile <authority.pem> -brief </dev/null

It prints the group it agreed on as ``Negotiated TLS1.3 group:`` and
fails the handshake when the service accepts none of the three. A host
listed in ``tls.classical_hosts`` of the runtime bootstrap file may also
negotiate ``secp384r1``, ``secp521r1`` or ``X25519``, and the target
logs a warning for each such handshake. The setting takes DNS names,
not addresses, and the config image cannot carry it.

The settings that name the services are in
:doc:`/reference/configuration`: ``enroll.url``, ``enroll.provider``,
``enroll.ca_file`` and ``tenant.token_file`` for the enrollment
service, and the tree subscription for the tree service. Set them up as
"Enroll through an enrollment service" in :doc:`/operate/run/attest`
and "Let a tree service name the tree" in
:doc:`/operate/run/deliver-packages` describe.

Run an enrollment service
-------------------------

The service takes two ``POST`` requests under ``enroll.url``:
``/v1/enroll`` with the target's request, answered with a credential
challenge, and ``/v1/enroll/answer`` with the target's answer,
answered with the result. A key it enrolls reads ``enrolled`` in the
backend from then on, so the service has the authority of whoever runs
``enroll-put`` (:ref:`R26 <tm-r26>` of :doc:`/security/threat-model`).

Answer a request
~~~~~~~~~~~~~~~~

The request names the target's attestation key and carries the tenant
token, the EC2 instance ID with the provider ``aws``, and the
endorsement key and its certificate with ``tpm``. Nothing in it is
authenticated, and anyone who reaches the service can send any of these
values. Before you answer:

1. Look the token up. Refuse a token no tenant has with status 403 and
   the reason ``policy``. A request without a token names no tenant.
   Whether you enroll it is your policy, and ``enroll-put`` takes no
   binding without a tenant.

2. Decide which endorsement key the request stands for, and check that
   the machine is yours and the token's tenant's:

   - ``aws``: the instance must be one of yours that you gave to that
     tenant. Take its endorsement key from the EC2 API, never from the
     target. Whoever can launch an instance that passes this check can
     enroll it.
   - ``tpm``: the endorsement key's name must be in your inventory as a
     machine of that tenant. The certificate shows that the key is in a
     genuine TPM, not that the machine is yours.

   Refuse anything else with 403 and ``policy``.

3. Write the keys into a file that ``attest challenge`` reads as
   evidence. It holds ``ak.name``, the request's ``ak_name``; ``ek``
   with ``type``, ``public``, the key's ``TPMT_PUBLIC`` area in
   lowercase hex, and ``name``; and with ``tpm`` the request's
   ``ek_certificate``. With ``tpm`` the request's ``ek`` goes in as it
   came:

   .. code-block:: json

      {"ak": {"name": "000b..."},
       "ek": {"type": "ecc-p384", "public": "0023...", "name": "000c..."},
       "ek_certificate": "MIIC..."}

4. Make the challenge for that attestation key under that endorsement
   key:

   .. code-block:: console

      operator$ shirudo attest challenge --evidence=keys.json \
          --ak-name=<ak-name> --ek-name=<ek-name> \
          --ek-ca=<tpm-vendor-roots> --output=challenge.json

   ``<ek-name>`` is the name from your inventory or from the EC2 API.
   ``--ek-ca`` is for ``tpm``: the PEM bundle of the TPM manufacturers'
   issuers, to which the certificate must chain as well. Leave it out
   for ``aws``. ``--require-p384-ek`` refuses an RSA endorsement key.
   The command prints the credential under ``Credential:``. When a
   check fails, it prints ``Verdict: FAIL`` and exits 1, and you refuse
   the request with 403 and ``policy``.

5. Choose a fresh nonce of 64 hex digits, for example with ``openssl
   rand -hex 32``, and keep the session: the nonce, the attestation key,
   the endorsement key name, the credential and the tenant. Answer with
   status 200, the nonce, a session token and the contents of
   ``challenge.json`` as ``challenge``.

The session token is 1 to 1024 characters of ``A-Z``, ``a-z``,
``0-9``, ``-`` and ``_``, and the target sends it back unchanged. Only
the TPM that holds the endorsement key can recover the credential from
the challenge, and the answer shows that the key is in that TPM only as
long as the target cannot read the credential anywhere else. A session
token that carries the session's state must therefore be encrypted and
authenticated.

Check an answer
~~~~~~~~~~~~~~~

The answer carries the session token and the evidence the target
collected with the nonce, which holds the credential its TPM recovered.

1. Open the session. Answer a token you cannot open, or a session you
   no longer keep, with status 410 and the reason ``expired``.

2. Write the answer's ``evidence`` member to a file and verify it:

   .. code-block:: console

      operator$ shirudo attest verify --evidence=answer.json \
          --nonce=<nonce> --ak-name=<ak-name> --ek-name=<ek-name> \
          --expect-credential=<credential>

   The values are the session's. A verification that passes exits 0
   with ``Verdict: OK`` and reports ``OK    attestation key: activated
   the credential made for it under the endorsement key``. Refuse
   anything else with 403 and ``verify``.

3. Record the binding: the attestation key name, the endorsement key
   name, the node ID you give the target, 1 to 255 bytes without a
   control character, and the tenant. A key already enrolled with
   another endorsement key, node ID or tenant is refused with 409 and
   ``rebound``, and its binding stays. The same binding again is no
   conflict, because a target enrolls again when its token or
   ``enroll.url`` changes, or with ``--force``. Answer it with
   ``enrolled``. In the example backend, ``enroll-put`` records it from
   standard input (:doc:`/operate/backend/run/jobs/enroll-put`), with your
   service as the ``source``. It refuses a binding that differs from the
   one loaded for the key, and ``--check`` finds that without loading
   anything.

4. Keep the evidence, the nonce and the credential. They verify again
   offline, and they are your record that the key is in a TPM you
   vouch for.

5. Answer with status 200 and the result ``enrolled``, the attestation
   key name and the node ID.

The target refuses a result that names another attestation key. On
``enrolled`` it writes ``/var/lib/shirudo/enrolled`` and asks no more
for that key, ``enroll.url`` and token.

What the target does with each status
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Status
     - What the target does
   * - 200
     - Goes on with the challenge, or records the enrollment.
   * - 400, 413
     - Fails with ``enroll_protocol`` and exit status 3.
       ``shirudo-enroll.service`` does not start the command again.
   * - 403, 409
     - Fails with ``enroll_refused`` and exit status 3, the reason in
       its message. The unit does not start the command again.
   * - 410
     - Starts over with a new request, once in a run. A second 410 in
       the run fails with ``enroll_unreachable`` and exit status 1.
   * - 429, 503 and any other
     - Fails with ``enroll_unreachable`` and exit status 1. The unit
       starts the command again after 10 seconds, the delay growing to a
       minute.

A target refused with exit status 3 asks again at its next boot, or
when you restart the unit. :doc:`/reference/cli/attest-enroll` lists
the failures.

Run a tree service
------------------

The service takes ``POST /v1/tree`` with the target's query, the name
of its attestation key and its tenant token, and answers with an
assignment: ``assigned`` with a tree ID, a repository and a reference,
or ``unassigned``. Every target asks at every ``bpm tree sync``, which
``shirudo-bpm-tree-sync.timer`` runs every minute, and gives up on an
answer after 30 seconds. An assignment is not signed. The target
fetches the tree it names, verifies it against the signers of its
config and holds it to the tree ID, as it does a tree its config names
(:ref:`R28 <tm-r28>` of :doc:`/security/threat-model`).

Before you answer:

1. Look the token up. Answer a token no tenant has with a status other
   than 200. The target's sync then fails under ``assignment_fetch``,
   and the target keeps its tree and what that tree loaded.

2. Check that the attestation key is enrolled into that tenant, for
   example in ``shirudo.enrollments``, and answer only for such a key.
   Nothing in the query shows that the sender holds that key. Whoever
   holds the tenant's token, which every image of the tenant carries,
   can name any attestation key, and without this check the holder of
   one tenant's token learns which tree the targets of another tenant
   follow.

3. Look up the tree you chose for that key, and answer ``assigned``
   with it, or ``unassigned`` for a key you assign no tree. On
   ``unassigned`` the sync ends with exit status 0 and unloads no
   upatch. A target that follows a tree stays on it, with what it
   loaded, and applies no operation appended to it as long as the
   service answers ``unassigned``.

4. Before you assign a target a tree other than the one it follows,
   publish the other tree with ``--accept-from <the-tree-it-follows>``,
   at ``bpm tree create`` or at a ``bpm tree append``
   (:doc:`/reference/cli/bpm-tree-create`,
   :doc:`/reference/cli/bpm-tree-append`). The target leaves its tree
   only for a publication that lists that tree in ``accepts``, and
   otherwise fails the sync under ``leave_check`` with ``tree <tree-id>
   does not accept nodes from tree <tree-id>``. A target that follows no
   tree yet takes any signed tree you name. A target goes back to a tree
   it left only at a publication no older than the one it left the tree
   at.

5. Name only registries you trust with the targets' registry
   credentials. The target presents the credentials of
   ``/etc/shirudo/bpm/environment`` to the registry an assignment
   names, except those an auth file gives for another host.

6. In the example backend, load the tree with ``tree-ingest`` before
   you assign it (:doc:`/operate/backend/run/jobs/tree-ingest`), or the
   backend reads the targets that follow it as ``publication unknown``.

A target names the tree it follows in its keepalive, and its evidence
carries a ``tree_leave`` event for each tree it left in the boot, so
the backend and ``attest verify`` show which trees the service sent it
to.

Test a service
--------------

Point a test target at the service and run the target's command:

.. code-block:: console

   target# shirudo attest enroll --force
   target# shirudo bpm tree sync --dry-run

``attest enroll`` exits 0 and logs ``attest enroll: enrolled as
<node>`` once the service enrolled the key. Then check the binding in
the backend, and verify the evidence you kept as step 2 of `Check an
answer`_ does. ``bpm tree sync --dry-run`` asks the service as a sync
does and prints a report with ``assigned``, and with ``leaving`` for a
leave it would make, but applies no new operation and makes no leave.

The mocks answer the same messages with fixed answers, and have a mode
for each failure a target must handle. Run one beside your service and
compare the answers to the same request. They need a Python built with
OpenSSL 3.5 or later, or no target can agree on a key exchange with
them. The tree mock, with a certificate whose ``subjectAltName`` is
``IP:127.0.0.1``:

.. code-block:: console

   $ mkdir log
   $ python3 testing/helper/tree-mock.py assign 15448 port log \
       fleet-base oci://registry.example.com/shirudo/fleet-base stable \
       tree.pem tree.key &
   $ curl -sS --cacert tree.pem -H 'Content-Type: application/json' \
       --data-binary @query.json https://127.0.0.1:15448/v1/tree
   {"schema": "shirudo.tree.assignment/1", "status": "assigned", "tree_id": "fleet-base", "endpoint": "oci://registry.example.com/shirudo/fleet-base", "reference": "stable"}

``query.json`` holds a query as :doc:`/reference/formats/tree-service`
shows it. The mock answers a query that is not in that form with
status 400 and any other with the assignment, whatever its token. It
keeps each query in ``log/<n>-query.json`` and writes ``POST /v1/tree:
200`` to ``log/log``. Its other modes are ``unassigned``;
``malformed``, an assignment without its reference, which fails the
sync under ``assignment_parse``; ``unavailable``, status 503;
``huge``, a reply past 4 KiB; and ``silent``, which keeps the first
query without an answer until the target gives up. The last three fail
the sync under ``assignment_fetch``.

:src:`testing/helper/enroll-mock.py` speaks the enrollment exchange for
the provider ``aws`` alone. It hands out a challenge that you made with
``attest challenge`` beforehand, under a fresh nonce and session, and
checks only that an answer names the nonce and attestation key of its
session. Its modes ``expire-once``, ``expire``, ``policy``,
``rebound``, ``other-key`` and ``huge`` give the target each refusal
and broken reply of the table above. The usage line at the top of each
mock lists its arguments. The functional tests ``t4105`` and ``t7119``
run every mode against a target (:doc:`/contribute/testing/testing`),
and their scripts show what the target does with each answer.

Next steps
----------

- :doc:`/operate/run/attest` to enroll through the service and verify
  a target's evidence
- :doc:`/operate/run/deliver-packages` to publish trees and move a
  target between them
- :doc:`/reference/formats/enroll` and
  :doc:`/reference/formats/tree-service` for the messages
- :doc:`/security/threat-model`, :ref:`R26 <tm-r26>` to
  :ref:`R29 <tm-r29>`, for what each service is trusted with

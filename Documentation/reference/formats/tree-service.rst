..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Tree service messages
=====================

The JSON documents of a tree service: the query a target sends to learn
which upatch tree it follows and the assignment it gets back, the
records operators store and read, the builds they allow their nodes,
the tenant tokens the service makes for them, and the token every operator call carries. :doc:`/operate/backend/tree-server` describes the service and
:doc:`upatch-tree` the tree an assignment points at.

:src:`tools/backend/schema/openapi/tree-service.yaml` gives the same calls as an OpenAPI 3.1
description, for a client generator or an API browser. This page and
the service are the reference: where the description differs from
either, the description is wrong.

Transport
---------

The service has two listeners, one for targets and one for operators.
Both speak HTTPS under TLS 1.3 with a hybrid ML-KEM key exchange and
present the same certificate. A body is ``application/json``. A path of
one listener is status 404 on the other.

.. list-table:: Node API
   :header-rows: 1
   :widths: 34 26 40

   * - Method and path
     - Body
     - Reply with status 200
   * - ``POST /v1/tree``
     - Query
     - Assignment

.. list-table:: Operator API
   :header-rows: 1
   :widths: 34 26 40

   * - Method and path
     - Body
     - Reply with status 200, or 201 where a call makes a record
   * - ``PUT /v1/trees/<tree-id>``
     - Tree record
     - The tree record as stored
   * - ``GET /v1/trees/<tree-id>``
     - None
     - Tree record
   * - ``DELETE /v1/trees/<tree-id>``
     - None
     - The tree record that was deleted
   * - ``GET /v1/trees``
     - None
     - Tree list
   * - ``PUT /v1/groups/<group>``
     - Group
     - The group as stored
   * - ``GET /v1/groups/<group>``
     - None
     - Group
   * - ``DELETE /v1/groups/<group>``
     - None
     - The group that was deleted
   * - ``GET /v1/groups``
     - None
     - Group list
   * - ``PUT /v1/nodes/<ak-name>``
     - Node
     - The node as stored
   * - ``GET /v1/nodes/<ak-name>``
     - None
     - Node, with ``enrollment``
   * - ``DELETE /v1/nodes/<ak-name>``
     - None
     - The node that was unbound
   * - ``GET /v1/nodes``
     - None
     - Node list
   * - ``PUT /v1/builds/<version-id>``
     - Build
     - The build as stored
   * - ``GET /v1/builds/<version-id>``
     - None
     - Build
   * - ``DELETE /v1/builds/<version-id>``
     - None
     - The build that was deleted
   * - ``GET /v1/builds``
     - None
     - Build list
   * - ``PUT /v1/machines/<ek-name>``
     - Machine
     - The machine as stored
   * - ``GET /v1/machines/<ek-name>``
     - None
     - Machine
   * - ``DELETE /v1/machines/<ek-name>``
     - None
     - The machine that was given up
   * - ``GET /v1/machines``
     - None
     - Machine list
   * - ``PUT /v1/aws-accounts/<account>``
     - AWS account
     - The account as stored
   * - ``GET /v1/aws-accounts/<account>``
     - None
     - AWS account
   * - ``DELETE /v1/aws-accounts/<account>``
     - None
     - The account that was taken away
   * - ``GET /v1/aws-accounts``
     - None
     - AWS account list
   * - ``POST /v1/tenant-tokens``
     - None
     - Status 201: the tenant token that was made, with the token
   * - ``GET /v1/tenant-tokens/<digest>``
     - None
     - Tenant token
   * - ``DELETE /v1/tenant-tokens/<digest>``
     - None
     - The tenant token that was retired
   * - ``GET /v1/tenant-tokens``
     - None
     - Tenant token list
   * - ``GET /v1/session``
     - None
     - Session
   * - ``POST /v1/login``
     - None
     - Login, with status 201 where the call made a tenant

Every call of the operator API carries a token in its ``Authorization``
header, ``Bearer <token>``. The token names the caller's tenant, which
no path and no body does. A call reads and changes the records of that
tenant only.

A list call takes the query string ``after=<name>``, ``limit=<n>``, or
both joined by ``&`` in either order, each once. With ``after`` it
answers with the records whose name sorts after ``<name>``, in byte
order. With ``limit``, 1 to 9999 in decimal digits without a leading
zero, the answer holds at most ``<n>`` records, and never more than
the policy's ``limits.list_entries``: a larger ``limit`` is not
refused. ``GET /v1/groups?after=prod&limit=20`` asks for the 20 groups
after ``prod``. No other call takes a query string.

``GET /healthz`` on either listener answers status 200 and the text
``ok``, without a token.
It says that the service runs. Whether a token is one the service
takes is what ``GET /v1/session`` answers.

.. list-table::
   :header-rows: 1
   :widths: 16 84

   * - Status
     - Meaning
   * - 200
     - The assignment, or the record, list or session the call asked
       for.
   * - 201
     - ``POST /v1/tenant-tokens``: the tenant token the call made.
   * - 400
     - The body is not the message the call takes, a name in the path
       is not in its form, or the query string is not one a list
       takes.
   * - 401
     - Operator API. The call has no token, or one the service does not
       accept. The reply has the header ``WWW-Authenticate: Bearer`` and
       does not say what was wrong.
   * - 404
     - The listener has no such path. On the operator API also: the
       tenant has no such record, a group names a tree, or a node a
       group, that the tenant does not have, or a node's key did not
       enroll into the tenant.
   * - 405
     - The path does not take the method.
   * - 408
     - The body did not arrive within 30 seconds.
   * - 409
     - A ``DELETE`` of a tree that a group names or of a group that a
       node is in, ``in use``. A ``POST`` of a tenant token for a tenant
       that has 16 made ones, ``too many tokens``. A ``DELETE`` of a
       tenant token of the enrollment service's policy, ``in the
       policy``.
   * - 413
     - The body is larger than its limit. A ``GET``, a ``DELETE`` or a
       ``POST`` of a tenant token takes no body.
   * - 429
     - The source address is over its limit.
   * - 503
     - The service could not ask ClickHouse and has no earlier answer
       for the key, or ClickHouse holds a record the service did not
       write.

The service checks a call in this order: path and method, the limit of
the source address, the size of the body, the token, the names and the
body, and then the records. A reply with a status other than 200 or
201 has a line of text for a body and no document.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Message
     - Largest body
   * - Query
     - 1 KiB
   * - Assignment
     - 4 KiB
   * - Tree record, group or node in a ``PUT``
     - 4 KiB
   * - List
     - 256 entries, or the fewer that ``limits.list_entries`` of the
       policy sets

A parser of the service refuses a member it does not know and a member
given twice.

Names and values
----------------

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Value
     - Form
   * - ``tree_id``
     - A package name (:doc:`bpm-formats`), 1 to 127 bytes: a letter or
       a digit, then letters, digits, ``.``, ``_`` and ``-``.
   * - ``endpoint``
     - ``oci://<host>[:<port>]/<repository>``, at most 511 bytes of
       printable ASCII without a space. No ``?``, ``#`` or ``@``. The
       repository has no ``..``, ``//`` or ``:`` and neither starts nor
       ends with ``/``.
   * - ``reference``
     - A tag or ``sha256:<digest>``, 1 to 127 bytes of printable ASCII
       without a space, ``/``, ``?``, ``#`` or ``..``.
   * - ``ak_name``
     - The name of a target's attestation key: ``000b`` and 64 lowercase
       hex digits.
   * - Group, tenant
     - 1 to 63 bytes: a lowercase letter or a digit, then lowercase
       letters, digits, ``.``, ``_`` and ``-``.
   * - Operator
     - 1 to 128 bytes without a control character.
   * - ``version_id``
     - The SHA-256 that names a build of shirudo, as ``shirudo version
       --version-id`` prints it: 64 lowercase hex digits.
   * - ``token_sha256``
     - The SHA-256 of a tenant token: 64 lowercase hex digits.
   * - ``ek_name``
     - The name of the endorsement key of a machine's TPM: ``000c`` and
       96 lowercase hex digits for the P-384 key, whose name is a
       SHA-384, or ``000b`` and 64 for the RSA key.
   * - ``node_id``
     - 1 to 255 bytes without a control character.
   * - ``account``
     - The ID of an AWS account: 12 digits.

The service checks ``tree_id``, ``endpoint`` and ``reference`` when an
operator stores a tree and again when it reads one, so an assignment
holds only values ``shirudo bpm tree sync`` takes.

Query
-----

.. code-block:: json

   {"schema": "shirudo.tree.query/1",
    "ak_name": "000b...",
    "tenant_token": "YWNtZS10ZW5hbnQtdG9rZW4tMDE"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.query/1``
   * - ``ak_name``
     - The name of the target's attestation key.
   * - ``tenant_token``
     - The token of the target's tenant, from the file
       ``tenant.token_file`` names: 22 to 256 characters of the token68
       alphabet of RFC 9110.

The service answers with the key's assignment only when the token is
one ``shirudo.tenant_tokens`` gives the tenant the key enrolled into.
For any other token the answer is ``unassigned``, as for a key bound
nowhere. The token is no proof of the key: whoever holds the tenant's
token and names a key of the tenant gets that key's assignment.

Assignment
----------

.. code-block:: json

   {"schema": "shirudo.tree.assignment/1",
    "status": "assigned",
    "tree_id": "fleet-base",
    "endpoint": "oci://registry.example.com/shirudo/fleet-base",
    "reference": "stable"}

.. code-block:: json

   {"schema": "shirudo.tree.assignment/1",
    "status": "unassigned"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.assignment/1``
   * - ``status``
     - ``assigned`` or ``unassigned``.
   * - ``tree_id``
     - With ``assigned`` only. The tree the node follows.
   * - ``endpoint``
     - With ``assigned`` only. The repository the tree is published in.
   * - ``reference``
     - With ``assigned`` only. The tag or digest to fetch.

The service writes the members in this order. A key that no operator
has bound and a key the service has never heard of get the same
``unassigned`` answer.

.. _tree-service-token:

Token
-----

A token is a JWT in the compact serialization of JWS: three parts of
base64url without padding, joined by ``.``, at most 4096 bytes. An
issuer outside the service signs it. The service takes a token as often
as it is sent until it expires.

.. list-table:: Header
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``alg``
     - ``EdDSA``, an Ed25519 signature, or ``ES256``, ECDSA with P-256
       and SHA-256. It must be the algorithm of the key that ``kid``
       names.
   * - ``kid``
     - Required. The ``kid`` of a key the service holds.
   * - ``typ``
     - Optional. A string.
   * - ``crit``
     - Refused.

The service passes over any other header member.

.. list-table:: Claims
   :header-rows: 1
   :widths: 26 74

   * - Claim
     - Value
   * - ``iss``
     - The issuer the policy names in ``tokens.issuer``.
   * - ``aud``
     - A string or an array of strings that holds the policy's
       ``tokens.audience``.
   * - ``iat``
     - When the token was issued, an integer of seconds since the epoch.
       Not later than the service's clock.
   * - ``exp``
     - When it expires, an integer. Later than the service's clock, and
       at most ``tokens.max_lifetime_s`` after ``iat``.
   * - ``nbf``
     - Optional. An integer, not later than the service's clock.
   * - ``sub``
     - The operator's name, 1 to 128 bytes without a control
       character. Where the policy names another claim in
       ``tokens.operator_claim``, that claim holds the name, in the
       same form and given once, and ``sub`` only has to be there.
   * - ``tenant``
     - The tenant's name. ``POST /v1/login`` takes a token without it.
       Every other call refuses one, unless the policy's
       ``tokens.tenant_from`` is ``members``: there a token has no
       ``tenant``, and one that has is refused.
   * - ``federated_claims``
     - Optional, and read by ``POST /v1/login`` alone: an object whose
       ``connector_id`` and ``user_id`` are strings, the account at the
       identity provider's connector, as Dex gives it for the scope
       ``federated:id``.

The service compares its clock with ``iat``, ``exp`` and ``nbf`` with
``tokens.leeway_s`` seconds to spare. It passes over any other claim.

With ``tokens.tenant_from`` ``members``, the tenant of a call is one
that ``shirudo.tenant_members`` gives the token's ``sub``. A call names
it in the header ``Shirudo-Tenant``, which holds one tenant's name, and
may leave the header out when the account has one tenant. The services
answer such a call, under a token they take, with status 403 and a line
of text:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Line
     - The account
   * - ``no tenant: log in first``
     - Has no tenant. ``POST /v1/login`` at the tree service makes one
       where the service makes tenants.
   * - ``several tenants: name one``
     - Has more than one, and the call has no ``Shirudo-Tenant``.
   * - ``not a member of the tenant``
     - Is no member of the tenant the header names.

A header that is given twice or holds no tenant's name is status 400.
With ``tokens.tenant_from`` ``claim``, a call may send the header too,
and one that names another tenant than the token's is status 403 with
the last line.

The key file is a JWK set of the issuer's public keys, 1 to 64:

.. code-block:: json

   {"keys": [
     {"kty": "OKP", "crv": "Ed25519", "kid": "2026-11",
      "x": "vAW_gfy6Vu7kSiizF56LLK_Rgr0mpRr_y9CeWGl_wbA"},
     {"kty": "EC", "crv": "P-256", "kid": "2026-11-ec",
      "x": "G8B3sCUUQTTavv643JggT27a0OhKj2ONKK1P_xUsag8",
      "y": "mq75ypttPF0TZzoAiyIMjUwhgiS1abosLpns-QXqI7c"}]}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``kty``, ``crv``
     - ``OKP`` with ``Ed25519``, or ``EC`` with ``P-256``.
   * - ``kid``
     - 1 to 128 bytes without a control character, unique in the file.
   * - ``x``
     - The public key of ``Ed25519``, or the x coordinate of a ``P-256``
       point: 32 bytes in base64url without padding.
   * - ``y``
     - With ``EC`` only. The y coordinate.
   * - ``use``
     - Optional. ``sig``.
   * - ``alg``
     - Optional. ``EdDSA`` for ``OKP``, ``ES256`` for ``EC``.

The service refuses a key file with a key of another type, a ``kid``
given twice or any other member, the ``d`` of a private key among them.

A set the service fetches from ``tokens.keys_url`` has the same form and
is at most 65536 bytes. There the service drops the members of a key
that the table does not list, passes over a key of another type, a
key with a ``d`` and a ``kid`` it has read already, reads at most the
first 64 keys, and refuses a set that leaves it none.

.. _tree-service-login:

Login
-----

``POST /v1/login`` answers with the tenants the account of the token
acts in. The token is checked as for every call, and it need name no
tenant: an identity provider's token names an account, in ``sub``, and
the service's table of members says which tenants that account has.

Where the policy's ``provision.enabled`` is set, the first login of an
account makes a tenant for it, with the account as its owner, and the
reply has status 201. The tenant's name is the token's
``federated_claims``, ``<connector_id>-<user_id>``: it does not change
when the account is renamed at the provider, and no caller chooses it.
A token without that claim, or whose two values do not make a tenant's
name, makes no tenant.

.. code-block:: json

   {"schema": "shirudo.tree.login/1",
    "operator": "alice@example.com",
    "tenants": [{"tenant": "github-583231", "role": "owner"}]}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.login/1``
   * - ``operator``
     - The operator's name from the token, as in a session.
   * - ``tenants``
     - The tenants the account acts in, in the order of their names, at
       most 64, each with ``tenant`` and the account's ``role`` there.
       ``owner`` is the role of the account a tenant was made for.
       Empty for an account that has none.

The call takes no body and no query string. Status 409 with the line
``too many tenants`` says that the service has made as many tenants as
``provision.max_tenants`` allows, and with ``in use`` that the tenant
the account would get was made for another account.

.. _tree-service-session:

Session
-------

``GET /v1/session`` answers with what the token of the call says, once
the service has checked it as it checks the token of every call. A
caller learns from it whether a token is good at this service, and for
how long, before it makes a call that changes a record.

.. code-block:: json

   {"schema": "shirudo.session/1", "tenant": "acme",
    "operator": "alice@example.com", "audience": "shirudo-tree",
    "expires": 1796688000}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.session/1``
   * - ``tenant``
     - The token's ``tenant``: whose records its calls read and change.
   * - ``operator``
     - The operator's name from the token, ``sub`` unless the policy
       names another claim, which the service records with every
       change.
   * - ``audience``
     - The policy's ``tokens.audience``, which says which service
       answered.
   * - ``expires``
     - The token's ``exp``, an integer of seconds since the epoch. The
       service takes the token for ``tokens.leeway_s`` longer.

The service reads no record for the answer: a tenant without any gets
one too. A token the service does not take is status 401, as for every
call, and a query string is status 400.

Tree record
-----------

.. code-block:: json

   {"schema": "shirudo.tree.record/1",
    "tree_id": "fleet-base",
    "endpoint": "oci://registry.example.com/shirudo/fleet-base",
    "reference": "stable"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.record/1``
   * - ``tree_id``
     - The tree's name. A reply has it. The body of a ``PUT`` may leave
       it out, and when it has it, it is the name in the path.
   * - ``endpoint``
     - The repository the tree is published in.
   * - ``reference``
     - The tag or digest a node fetches.

A ``PUT`` stores the record under the name in its path, in place of one
the tenant has under that name.

Tree list
---------

.. code-block:: json

   {"schema": "shirudo.tree.records/1",
    "trees": [
      {"tree_id": "fleet-base",
       "endpoint": "oci://registry.example.com/shirudo/fleet-base",
       "reference": "stable"}],
    "next": "fleet-base"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.records/1``
   * - ``trees``
     - The tenant's trees in the byte order of ``tree_id``, at most 256,
       each with the members of a tree record but ``schema``.
   * - ``next``
     - Only when the tenant has more trees than the list holds: the
       ``tree_id`` to pass as ``after`` for the ones that follow.

Group
-----

.. code-block:: json

   {"schema": "shirudo.tree.group/1",
    "group": "prod",
    "tree_id": "fleet-base"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.group/1``
   * - ``group``
     - The group's name. A reply has it. The body of a ``PUT`` may leave
       it out, and when it has it, it is the name in the path.
   * - ``tree_id``
     - The tree the nodes of the group follow, a tree of the same
       tenant.

Group list
----------

.. code-block:: json

   {"schema": "shirudo.tree.groups/1",
    "groups": [{"group": "prod", "tree_id": "fleet-base"}]}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.groups/1``
   * - ``groups``
     - The tenant's groups in the byte order of ``group``, at most 256,
       each with the members of a group but ``schema``.
   * - ``next``
     - As in a tree list, with the ``group`` to pass as ``after``.

Node
----

.. code-block:: json

   {"schema": "shirudo.tree.node/1",
    "ak_name": "000b...",
    "group": "prod"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.node/1``
   * - ``ak_name``
     - The name of the node's attestation key. A reply has it. The body
       of a ``PUT`` may leave it out, and when it has it, it is the name
       in the path.
   * - ``group``
     - The group the node is in, a group of the same tenant.

A key is bound only in the tenant it enrolled into. A ``PUT``, a
``GET`` or a ``DELETE`` for a key of another tenant, or one that has not
enrolled, is status 404, as for a key nobody holds.

A ``GET`` answers for every key that enrolled into the caller's tenant,
and says how it enrolled:

.. code-block:: json

   {"schema": "shirudo.tree.node/1",
    "ak_name": "000b...",
    "group": null,
    "enrollment": {"node_id": "rack3-node07", "source": "machines:acme"}}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``group``
     - The group the node is in, or ``null`` for a key that enrolled
       and is in no group. A ``DELETE`` of such a key is status 404:
       there is no binding to remove.
   * - ``enrollment``
     - ``node_id`` and ``source`` as ``shirudo.enrollments`` has them
       for the key (:doc:`/operate/backend/tables/reference`): the name
       the node was given and what vouched for the key, each at most
       256 bytes. ``null`` for a key in a group of the tenant whose
       enrollment the table no longer has.

The reply to a ``PUT`` or a ``DELETE``, and an entry of a list, have
neither ``enrollment`` nor a ``null`` group.

Node list
---------

.. code-block:: json

   {"schema": "shirudo.tree.nodes/1",
    "nodes": [{"ak_name": "000b...", "group": "prod"}]}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.nodes/1``
   * - ``nodes``
     - The tenant's nodes in the byte order of ``ak_name``, at most 256,
       each with the members of a node but ``schema``.
   * - ``next``
     - As in a tree list, with the ``ak_name`` to pass as ``after``.

Build
-----

A build of shirudo the tenant's nodes may run. Check 3 of the backend's
node status (:doc:`/operate/backend/status`) fails a node whose
keepalive reports a ``version_id`` that neither its tenant nor the
backend's operator allows.

.. code-block:: json

   {"schema": "shirudo.tree.build/1",
    "version_id": "d6d918ad22ff597579e6678bef75adca84d30f9661e0b7bbdbf534eebc138c1f",
    "note": "shirudo 2026.11"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.build/1``
   * - ``version_id``
     - The build. A reply has it. The body of a ``PUT`` may leave it
       out, and when it has it, it is the name in the path.
   * - ``note``
     - What the build is, for people: at most 256 bytes without a
       control character. A reply has it, empty for a build put without
       one. The body of a ``PUT`` may leave it out.

A ``PUT`` of a build the tenant allows already replaces its note. The
calls read and change the tenant's own builds: one the backend's
operator allows to every tenant with :src:`tools/put-shirudo-build` is
status 404 by name and in no list.

Build list
----------

.. code-block:: json

   {"schema": "shirudo.tree.builds/1",
    "builds": [{"version_id": "d6d918ad...", "note": "shirudo 2026.11"}]}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.builds/1``
   * - ``builds``
     - The builds the tenant allows in the byte order of ``version_id``,
       at most 256, each with the members of a build but ``schema``.
   * - ``next``
     - As in a tree list, with the ``version_id`` to pass as ``after``.

Machine
-------

A machine the tenant claims, by the endorsement key of its TPM.

.. code-block:: json

   {"schema": "shirudo.tree.machine/1",
    "ek_name": "000b5df95df95df95df95df95df95df95df95df95df95df95df95df95df95df95df9",
    "node_id": "rack3-node07"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.machine/1``
   * - ``ek_name``
     - The key. A reply has it. The body of a ``PUT`` may leave it out,
       and when it has it, it is the name in the path.
   * - ``node_id``
     - What the tenant calls the machine.

A ``PUT`` of a machine the tenant claims already replaces its node ID.
A claim is its tenant's own: a key another tenant claims is status 404
by name and in no list of the caller, and a ``PUT`` of it claims it for
the caller's tenant as well. A tenant claims at
most ``limits.tenant_machines`` machines, and one more is status 409
with the line ``too many machines``.

Machine list
------------

.. code-block:: json

   {"schema": "shirudo.tree.machines/1",
    "machines": [{"ek_name": "000b5df9...", "node_id": "rack3-node07"}]}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.machines/1``
   * - ``machines``
     - The machines the tenant claims in the byte order of ``ek_name``,
       at most 256, each with the members of a machine but ``schema``.
   * - ``next``
     - As in a tree list, with the ``ek_name`` to pass as ``after``.

AWS account
-----------

An AWS account the tenant registers, with the role the enrollment
service assumes in it and what an instance of it must be to enroll.

.. code-block:: json

   {"schema": "shirudo.tree.aws-account/1",
    "account": "111122223333",
    "role": "shirudo-enroll",
    "regions": ["us-east-1", "eu-west-1"],
    "image_ids": ["ami-0123456789abcdef0"],
    "require_tags": {"shirudo": "enroll"},
    "external_id": "shirudo:acme",
    "principal": "arn:aws:iam::999900001111:role/shirudo-backend"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.aws-account/1``
   * - ``account``
     - The account. A reply has it. The body of a ``PUT`` may leave it
       out, and when it has it, it is the account in the path.
   * - ``role``
     - The name of the IAM role in the account, 1 to 64 of the
       characters IAM takes in one: letters, digits and ``+=,.@_-``.
       Never an ARN and never under a path: the enrollment service
       builds the ARN from the account, so a role of another account
       cannot be named.
   * - ``regions``
     - The regions an instance is looked for in, in this order: 1 to
       16, each once.
   * - ``image_ids``
     - The AMIs an instance may run, at most 32, each once. Empty
       accepts any, and so does a ``PUT`` without the member.
   * - ``require_tags``
     - The tags an instance must carry, key to value, at most 8, each
       within the bounds EC2 puts on a tag: a key of 1 to 128 bytes, a
       value of at most 256, neither with a control character. A
       ``PUT`` without the member requires none.
   * - ``external_id``
     - In a reply only: ``shirudo:`` and the name of the caller's
       tenant, which the enrollment service gives as the external ID
       when it assumes the role for that tenant. The role's trust
       policy requires it in ``sts:ExternalId``.
   * - ``principal``
     - In a reply only, and only where the service's policy sets
       ``aws_principal``: the ARN the role's trust policy names as the
       one that may assume it.

A ``PUT`` of an account the tenant registers already replaces what it
says. The service stores what it is given: it checks nothing about the
account and calls AWS nowhere. A registration is its tenant's own, as a
machine is: an account another tenant registers is status 404 by name
and in no list of the caller, and a ``PUT`` of it registers it for the
caller's tenant as well. A body with ``external_id`` or ``principal``
is status 400. A tenant registers at most
``limits.tenant_aws_accounts`` accounts, and one more is status 409 with
the line ``too many aws accounts``.

AWS account list
----------------

.. code-block:: json

   {"schema": "shirudo.tree.aws-accounts/1",
    "accounts": [{"account": "111122223333", "role": "shirudo-enroll",
                  "regions": ["us-east-1"], "image_ids": [],
                  "require_tags": {}}]}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.aws-accounts/1``
   * - ``accounts``
     - The accounts the tenant registers in the order of ``account``,
       at most 256, each with the members of an AWS account but
       ``schema``, ``external_id`` and ``principal``.
   * - ``next``
     - In an answer that does not hold the whole list: the account to
       pass as ``after`` for the rest.

Tenant token
------------

A token the tenant's targets send, as the service knows it: by its
SHA-256. ``POST /v1/tenant-tokens`` has the service make one for the
caller's tenant. The call takes no body, no name and no query string,
and its reply, status 201, is the only message that ever holds the
token:

.. code-block:: json

   {"schema": "shirudo.tree.tenant-token/1",
    "token_sha256": "4e5d0d1c...",
    "source": "operator",
    "put_by": "alice@example.com",
    "token": "At7QthZVvtIZ6BjMkWcDvc67zgKhgweVCplGxEKErss"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.tenant-token/1``
   * - ``token_sha256``
     - The SHA-256 of the token, which names it in every other call.
   * - ``source``
     - ``operator`` for a token the service made, ``policy`` for one
       whose digest ``tenants-put`` loaded from the enrollment
       service's policy.
   * - ``put_by``
     - The operator whose call made the token. Empty for a token of the
       policy.
   * - ``token``
     - Only in the reply to the ``POST``: the token, 32 random bytes in
       base64url without padding, 43 characters. The service stores
       its SHA-256 and not the token.

A ``GET`` of ``/v1/tenant-tokens/<digest>`` answers with the same
document without ``token``, for a token of either source that the
caller's tenant has and that is not retired. A ``DELETE`` retires a
token whose ``source`` is ``operator`` and answers with the document of
the token it retired. For a token of the policy it is status 409 with
the line ``in the policy``. A digest the tenant does not have, another
tenant's among them, is status 404 for both.

A tenant has at most 16 tokens whose ``source`` is ``operator`` at once.
A ``POST`` for a tenant that has them is status 409 with the line ``too
many tokens``, and makes none.

Tenant token list
-----------------

.. code-block:: json

   {"schema": "shirudo.tree.tenant-tokens/1",
    "tokens": [{"token_sha256": "4e5d0d1c...", "source": "operator",
                "put_by": "alice@example.com"},
               {"token_sha256": "9a01b7f2...", "source": "policy",
                "put_by": ""}]}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.tenant-tokens/1``
   * - ``tokens``
     - The tenant's tokens of both sources that are not retired, in the
       byte order of ``token_sha256``, at most 256, each with the
       members of a tenant token but ``schema`` and ``token``.
   * - ``next``
     - As in a tree list, with the ``token_sha256`` to pass as
       ``after``.

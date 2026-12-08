..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

upatch service messages
=======================

The JSON documents of a upatch service: the records of the upatches a
tenant has published, which operators put and read, the trees the
service publishes for a tenant, and the upatches it adds to a tree and
deletes from one. :doc:`/operate/backend/upatch-server` describes the
service and :doc:`upatch-tree` the tree a publication is.

:src:`tools/backend/schema/openapi/upatch-service.yaml` gives the same calls as an OpenAPI 3.1
description, for a client generator or an API browser. This page and
the service are the reference: where the description differs from
either, the description is wrong.

Transport
---------

The service has one listener, for operators. It speaks HTTPS under TLS
1.3 with a hybrid ML-KEM key exchange. A body is ``application/json``.

.. list-table::
   :header-rows: 1
   :widths: 40 20 40

   * - Method and path
     - Body
     - Reply with status 200
   * - ``PUT /v1/upatches/<id>``
     - upatch record
     - The upatch record as stored
   * - ``GET /v1/upatches/<id>``
     - None
     - upatch record, of the version put last
   * - ``GET /v1/upatches/<id>?version=<version>``
     - None
     - upatch record, of that version
   * - ``DELETE /v1/upatches/<id>?version=<version>``
     - None
     - The upatch record that was deleted
   * - ``DELETE /v1/upatches/<id>``
     - None
     - The upatch record that was deleted, when the upatch had one
       version
   * - ``GET /v1/upatches``
     - None
     - upatch list
   * - ``PUT /v1/publications/<tree-id>``
     - Publication request
     - Publication
   * - ``GET /v1/publications/<tree-id>``
     - None
     - Publication
   * - ``DELETE /v1/publications/<tree-id>``
     - None
     - The publication whose record was removed, with where it is and
       no more
   * - ``GET /v1/publications``
     - None
     - Publication list
   * - ``PUT /v1/publications/<tree-id>/upatches/<id>``
     - Append request
     - Change
   * - ``DELETE /v1/publications/<tree-id>/upatches/<id>``
     - None
     - Change
   * - ``GET /v1/certificate``
     - None
     - Certificate
   * - ``GET /v1/session``
     - None
     - Session, as the tree service answers it
       (:ref:`tree-service-session`), with this service's audience

Every call carries a token in its ``Authorization`` header, ``Bearer
<token>``, in the form the tree service takes
(:ref:`tree-service-token`), from the issuer and for the audience the
upatch service's policy names. The token names the caller's tenant,
which no path and no body does. A call reads and changes the records of
that tenant only.

A query string is taken as it is sent, without percent-decoding: no
value it may hold needs any. Only the calls shown with one, and the two
lists, take a query string.

``GET /healthz`` answers status 200 and the text ``ok``, without a
token.
It says that the service runs. Whether a token is one the service
takes is what ``GET /v1/session`` answers, for a tenant the policy does
not name too: it reads the token and no record.

.. list-table::
   :header-rows: 1
   :widths: 16 84

   * - Status
     - Meaning
   * - 200
     - The record, publication, change, list or session the call asked
       for. A ``PUT`` that finds what it asks for in place answers 200
       too.
   * - 400
     - The body is not the message the call takes, a name in the path
       is not in its form, or the query string is not one the call
       takes.
   * - 401
     - The call has no token, or one the service does not accept. The
       reply has the header ``WWW-Authenticate: Bearer`` and does not
       say what was wrong.
   * - 403
     - A ``PUT`` whose ``reference`` is on another registry than the
       service's, or not under the namespace the policy gives the
       tenant.
   * - 404
     - The listener has no such path, the policy does not name the
       token's tenant on a call other than ``GET /v1/session``, or the
       tenant has no such upatch or version in
       its catalog, no publication of that name, or no such upatch in
       the tree.
   * - 405
     - The path does not take the method.
   * - 408
     - The body did not arrive within 30 seconds.
   * - 409
     - The state of the catalog, of a tree or of the registry does not
       allow the change. The body names the reason, see `Refusals with
       status 409`_.
   * - 413
     - The body is larger than its limit. A ``GET`` or a ``DELETE`` takes
       no body.
   * - 429
     - The source address is over its limit, with ``too many
       requests``; or the call would publish, or delete from the
       catalog, while another call publishes, with ``a publish is
       running``.
   * - 503
     - The service could not ask ClickHouse, ClickHouse holds a row the
       service did not write, or the registry could not be asked what a
       tree's reference holds, before a change or after one.

The service checks a call in this order: path and method, the limit of
the source address, the size of the body, the token, the tenant, the
``id``, the query string and the body, and then the records. A reply
with a status other than 200 has a line of text for a body and no
document.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Message
     - Largest body
   * - upatch record in a ``PUT``
     - 16 KiB
   * - Publication request, append request
     - 4 KiB
   * - upatch list
     - 64 entries, or the fewer that ``limits.list_upatches`` of the
       policy sets
   * - Publication list
     - 256 entries, or the fewer that ``limits.list_publications`` sets
   * - upatches of one publication
     - 256

A parser of the service refuses a member it does not know and a member
given twice, in the selector too.

Names and values
----------------

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Value
     - Form
   * - ``id``
     - A upatch name: letters, digits, ``.``, ``_`` and ``-``, not
       starting with ``.``, at most 255 bytes with each ``.`` counted
       twice.
   * - ``package``
     - A package name (:doc:`bpm-formats`), 1 to 127 bytes: a letter or
       a digit, then letters, digits, ``.``, ``_`` and ``-``.
   * - ``version``
     - 1 to 127 bytes: a letter or a digit, then letters, digits,
       ``.``, ``_``, ``+`` and ``-``, without ``..``.
   * - ``reference``
     - ``oci://<registry>/<repository>:<version>``. The registry is a
       host name or an IPv4 address with a port when it has one. The
       repository is one or more components, each a letter or a digit
       and then letters, digits, ``.``, ``_`` and ``-`` without ``..``,
       joined by ``/``. What comes before ``:<version>`` is at most 511
       bytes.
   * - ``manifest_digest``
     - ``sha256:`` and 64 lowercase hex digits.
   * - Advisory
     - 1 to 255 bytes of letters, digits, ``.``, ``_``, ``:`` and
       ``-``, as a Beefile's ``fixes`` holds them
       (:doc:`beefile`).
   * - ``description``
     - At most 1024 bytes of text without a control character. It may
       be empty.
   * - Tenant
     - 1 to 63 bytes: a lowercase letter or a digit, then lowercase
       letters, digits, ``.``, ``_`` and ``-``.
   * - ``<tree-id>`` of a publication
     - 1 to 63 bytes of lowercase letters and digits, with single
       ``.``, ``_`` or ``-`` between them. It is the tree's ID and the
       last component of the repository the tree is published in.
   * - A tree in ``accepts``
     - A tree ID: a package name, 1 to 127 bytes.
   * - A tree in ``merge_from``
     - The ``<tree-id>`` of a publication.

The service checks every value when an operator puts a record and
again when it reads one.

upatch record
-------------

.. code-block:: json

   {"schema": "shirudo.upatch.record/1",
    "id": "xfs-fix",
    "package": "xfs-fix",
    "version": "1.0.0",
    "reference": "oci://registry.example.com/acme/xfs-fix:1.0.0",
    "manifest_digest": "sha256:65fc5d3d8fe2b0e1a8d3b1f0c1e5a7b9d2c4e6f8a0b1c2d3e4f5a6b7c8d9e0f1",
    "fixes": ["CVE-2026-63984"],
    "selector": {"architecture": ["x86_64"]},
    "description": "Bounds the extent count"}

A reply has every member, in this order.

.. list-table::
   :header-rows: 1
   :widths: 22 14 64

   * - Member
     - In a ``PUT``
     - Value
   * - ``schema``
     - Required
     - ``shirudo.upatch.record/1``
   * - ``id``
     - Optional
     - The upatch, the ``id`` of the package's ``[upatches.tree]``
       entry. When a body has it, it is the ``id`` in the path.
   * - ``package``
     - Optional
     - The package, the last component of the reference's repository.
       When a body has it, it is that component.
   * - ``version``
     - Optional
     - The package's version, the tag of the reference. When a body has
       it, it is that tag.
   * - ``reference``
     - Required
     - Where the package is published.
   * - ``manifest_digest``
     - Required
     - The digest of the package's manifest.
   * - ``fixes``
     - Optional
     - The advisories the upatch fixes, at most 16, each once. A reply
       has them in byte order. Default: none.
   * - ``selector``
     - Optional
     - An object, at most 1024 bytes once written without white space.
       The service keeps it with the keys of every object in byte
       order and does not evaluate it. Default: ``{}``.
   * - ``description``
     - Optional
     - Default: empty.

A ``PUT`` stores the record as a version of the upatch in its path. A
version the tenant has at the same ``reference`` is replaced. A record
that equals the one stored changes nothing and answers status 200 too.

upatch list
-----------

.. code-block:: json

   {"schema": "shirudo.upatch.records/1",
    "upatches": [
      {"id": "ssl-fix", "package": "ssl-fix", "version": "2.0.0",
       "reference": "oci://registry.example.com/acme/ssl-fix:2.0.0",
       "manifest_digest": "sha256:0a1b...", "fixes": [], "selector": {},
       "description": ""},
      {"id": "xfs-fix", "package": "xfs-fix", "version": "1.0.0",
       "reference": "oci://registry.example.com/acme/xfs-fix:1.0.0",
       "manifest_digest": "sha256:65fc...", "fixes": ["CVE-2026-63984"],
       "selector": {"architecture": ["x86_64"]},
       "description": "Bounds the extent count"}],
    "next": "xfs-fix/1.0.0"}

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.upatch.records/1``
   * - ``upatches``
     - The tenant's upatches, each version an entry: a upatch record
       without ``schema``. They are in the byte order of ``id`` and,
       for one upatch, of ``version``, so ``1.10.0`` comes before
       ``1.9.0``.
   * - ``next``
     - Only when the tenant has more entries than the reply holds:
       the ``<id>/<version>`` of the last one.

The call takes the query string ``after=<id>/<version>`` and answers
with the entries after that place, which need not be an entry. Pass a
reply's ``next`` to get the rest. It takes ``limit=<n>`` as well, alone
or joined to ``after`` by ``&`` in either order: 1 to 9999 in decimal
digits without a leading zero. The answer then holds at most ``<n>``
entries, and never more than the policy's ``limits.list_upatches``: a
larger ``limit`` is not refused.

Publication request
-------------------

The body of ``PUT /v1/publications/<tree-id>``.

.. code-block:: json

   {"schema": "shirudo.upatch.publication/1",
    "accepts": ["qa-observe"]}

.. list-table::
   :header-rows: 1
   :widths: 22 14 64

   * - Member
     - In a ``PUT``
     - Value
   * - ``schema``
     - Required
     - ``shirudo.upatch.publication/1``
   * - ``tree_id``
     - Optional
     - When a body has it, it is the name in the path.
   * - ``accepts``
     - Optional
     - The IDs of the trees whose nodes may leave them for this one, at
       most 16, each once and none of them the tree itself. Default:
       none.
   * - ``merge_from``
     - Optional
     - The names of the trees this one takes its operations from, 1 to
       16, each once and none of them the tree itself, which makes it a
       merged tree (:doc:`upatch-tree`). Each is a tree the service
       publishes for the caller's tenant. Default: the tree merges none.

The call publishes the first generation of the tree, without
operations, at ``oci://<registry>/<namespace>/trees/<tree-id>`` under
the tag ``stable``, and stores that place as the tenant's tree record
of that name with the tree service (:doc:`tree-service`). Where the
service already published the tree with that list, or finds an empty
first generation of the tree with that list at that place, it
publishes nothing and stores the record where it is missing.

With ``merge_from`` the first generation names each source at
``oci://<registry>/<namespace>/trees/<source>``, the caller's tenant's
place for a tree of that name, and the call then copies into the tree
what its sources hold, as `Merges`_ says. A name the tenant has no
tree of that the service publishes is answered with status 404,
whether another tenant has such a tree or nobody has, and nothing is
published. A ``PUT`` of a merged tree the service published with the
same sources runs the merge again and answers with where the tree
then stands.

Merges
------

A merged tree holds copies of the operations of its sources and takes
none from an operator: a ``PUT`` or a ``DELETE`` of a upatch in it is
refused with status 409. Right after the service publishes an
operation in a tree, it runs ``shirudo bpm tree merge`` for every tree
of the same tenant that names that tree in ``merge_from``, in the byte
order of their names, and then for the trees that merge those, at most
64 runs a change. Only trees of the caller's tenant are looked for: a
change to one tenant's tree runs no merge of another tenant's tree,
whatever the two are called.

The reply to the change is the change's own, whatever became of the
merges: the operation is in the source's publication either way. A
merge that fails publishes nothing, for instance where two sources add
an upatch of the same name (:doc:`/reference/cli/bpm`). The merged
tree then has ``merge_failed`` in its publication until a merge of it
passes. The next change to one of its sources runs the merge again,
and so does a ``PUT`` of the merged tree; until then the status of its
nodes says ``FAIL lagging`` once ``stuck_seconds`` have passed
(:doc:`/operate/backend/status`).

Publication
-----------

.. code-block:: json

   {"schema": "shirudo.upatch.publication/1",
    "tree_id": "qa-enforce",
    "endpoint": "oci://registry.example.com/acme/trees/qa-enforce",
    "reference": "stable",
    "accepts": ["qa-observe"],
    "generation": 3,
    "head_seq": 2,
    "manifest_digest": "sha256:41c7...",
    "upatches": [
      {"id": "xfs-fix", "version": "1.0.0",
       "reference": "oci://registry.example.com/acme/xfs-fix:1.0.0",
       "seq": 2}]}

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.upatch.publication/1``
   * - ``tree_id``
     - The tree's ID.
   * - ``endpoint``, ``reference``
     - Where the tree is published, as the tenant's tree record has
       it. The reference is ``stable``.
   * - ``accepts``
     - The trees the tree accepts nodes from, in byte order.
   * - ``merge_from``
     - Only for a merged tree: its sources, in byte order, which is the
       order a merge copies them in.
   * - ``merge_failed``
     - ``true``, and only when the merge the service ran last for the
       tree published nothing.
   * - ``generation``, ``head_seq``, ``manifest_digest``
     - The generation, the newest sequence number and the manifest
       digest of the publication the service made last.
   * - ``upatches``
     - The upatches the tree holds, in the byte order of ``id``: each
       with its ``version``, the ``reference`` of the package it was
       added from and the ``seq`` of the operation that added it. A
       merged tree has no such member: read what it holds from its
       sources.

Every member after ``reference`` is the service's own record of what it
published, not read from the registry for the call. A reply lacks them
all for a tree whose record is at the service's place and which the
service did not publish, and the reply to a ``DELETE`` lacks them too.

Publication list
----------------

.. code-block:: json

   {"schema": "shirudo.upatch.publications/1",
    "publications": [
      {"tree_id": "qa-enforce",
       "endpoint": "oci://registry.example.com/acme/trees/qa-enforce",
       "reference": "stable"}],
    "next": "qa-enforce"}

``publications`` has the tenant's tree records at the place the service
publishes a tree of that name at, in the byte order of ``tree_id``:
each a publication with its first three members and no ``schema``.
``next`` is there only when the tenant has more tree records than the
call read: pass it as the query string ``after=<tree-id>`` to get the
rest. A reply may hold fewer entries than a full one and still have a
``next``. The call takes ``limit=<n>`` as the list of upatches does,
with the policy's ``limits.list_publications`` as the most an answer
holds.

Append request
--------------

The body of ``PUT /v1/publications/<tree-id>/upatches/<id>``.

.. code-block:: json

   {"schema": "shirudo.upatch.append/1",
    "version": "1.0.0"}

.. list-table::
   :header-rows: 1
   :widths: 22 14 64

   * - Member
     - In a ``PUT``
     - Value
   * - ``schema``
     - Required
     - ``shirudo.upatch.append/1``
   * - ``version``
     - Optional
     - The version of the upatch in the tenant's catalog to add.
       Default: the version put last.

The call publishes the tree's next generation with one ``add``
operation, made from the package the catalog names for that version of
the upatch and from the entry of the upatch's ``id`` in it, once the
tree's reference is found to hold the publication the service made
last. The
``DELETE`` of the same path takes no body and publishes one ``delete``
operation, made from the package the upatch was added from.

Change
------

.. code-block:: json

   {"schema": "shirudo.upatch.change/1",
    "tree_id": "qa-enforce",
    "upatch": "xfs-fix",
    "version": "1.0.0",
    "op": "add",
    "seq": 2,
    "generation": 3,
    "manifest_digest": "sha256:41c7..."}

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.upatch.change/1``
   * - ``tree_id``, ``upatch``, ``version``
     - The tree, the upatch and the version the operation is about.
   * - ``op``
     - ``add`` or ``delete``.
   * - ``seq``
     - The sequence number of the operation in the tree.
   * - ``generation``, ``manifest_digest``
     - The generation and the manifest digest of the publication that
       holds the operation as its newest.

A ``PUT`` of the version a tree holds publishes nothing and answers
with the change that added it.

Certificate
-----------

The certificate the service signs the tenant's trees under.

.. code-block:: json

   {"schema": "shirudo.upatch.certificate/1",
    "cert_der": "MIIdHTCCC...",
    "cert_sha256": "9f2c..."}

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.upatch.certificate/1``
   * - ``cert_der``
     - The certificate, X.509 in DER, in base64 with padding.
   * - ``cert_sha256``
     - The SHA-256 of that DER, 64 lowercase hex digits.

The call takes no query string: one is status 400. Status 503 says the
service cannot read the certificate, or could not make the key of a
tenant its policy does not name.

Refusals with status 409
------------------------

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Body
     - The call and what it found
   * - ``the version has another reference``
     - ``PUT`` of a upatch: the catalog has that version at another
       ``reference``.
   * - ``several versions``
     - ``DELETE`` of a upatch without ``version``: the upatch has more
       than one.
   * - ``in a tree``
     - ``DELETE`` of a upatch: a tree the service publishes holds the
       version.
   * - ``a tree record of that name is elsewhere``
     - ``PUT`` of a publication: the tenant's tree record of that name
       has another endpoint or another reference.
   * - ``the publication accepts other trees``
     - ``PUT`` of a publication: the service published the tree with
       another ``accepts``.
   * - ``the publication merges other trees``
     - ``PUT`` of a publication: the service published the tree with
       another ``merge_from``, or with none.
   * - ``the repository holds another publication``
     - ``PUT`` of a publication: the tree's place holds a publication
       of another tree, with operations, with another ``accepts`` or
       with other sources.
   * - ``a merged tree takes its operations from it``
     - ``DELETE`` of a publication: a merged tree the service publishes
       names the tree in ``merge_from``.
   * - ``a merged tree takes its upatches from the trees it merges``
     - ``PUT`` or ``DELETE`` of a upatch in a merged tree.
   * - ``in use``
     - ``DELETE`` of a publication: a group is bound to the tree.
   * - ``the service did not publish the tree``
     - ``PUT`` or ``DELETE`` of a upatch in a tree: the tree's record
       is at the service's place and the service has no record of
       publishing it.
   * - ``in the tree at another version``
     - ``PUT`` of a upatch in a tree: the tree holds another version of
       the upatch, or the same version from another package.
   * - ``the tree holds as many upatches as it may``
     - ``PUT`` of a upatch in a tree that holds 256.
   * - ``not published``
     - ``PUT`` or ``DELETE`` of a upatch in a tree: ``shirudo bpm tree
       append`` refused, and the registry holds the publication the
       tree had.
   * - ``the tree was changed outside the service``
     - ``PUT`` or ``DELETE`` of a upatch in a tree: the tree's
       reference holds another publication than the one the service
       made last, read before the change, or after it neither that one
       nor one that extends it by the change.

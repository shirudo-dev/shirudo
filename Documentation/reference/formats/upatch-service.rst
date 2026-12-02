..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

upatch service messages
=======================

The JSON documents of a upatch service: the records of the upatches a
tenant has published, which operators put and read, and the list of
them. :doc:`/operate/backend/upatch-server` describes the service.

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

Every call carries a token in its ``Authorization`` header, ``Bearer
<token>``, in the form the tree service takes
(:ref:`tree-service-token`), from the issuer and for the audience the
upatch service's policy names. The token names the caller's tenant,
which no path and no body does. A call reads and changes the records of
that tenant only.

A query string is taken as it is sent, without percent-decoding: no
value it may hold needs any. A ``PUT`` takes none.

``GET /healthz`` answers status 200 and the text ``ok``, without a
token.

.. list-table::
   :header-rows: 1
   :widths: 16 84

   * - Status
     - Meaning
   * - 200
     - The record or the list the call asked for.
   * - 400
     - The body is not the message the call takes, the ``id`` in the
       path is not in its form, or the query string is not one the call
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
     - The listener has no such path, the tenant has no such upatch or
       version, or the policy does not name the token's tenant.
   * - 405
     - The path does not take the method.
   * - 408
     - The body did not arrive within 30 seconds.
   * - 409
     - A ``PUT`` of a version the tenant has at another ``reference``,
       or a ``DELETE`` without ``version`` of a upatch that has more
       than one version.
   * - 413
     - The body is larger than its limit. A ``GET`` or a ``DELETE`` takes
       no body.
   * - 429
     - The source address is over its limit.
   * - 503
     - The service could not ask ClickHouse, or ClickHouse holds a
       record the service did not write.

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
   * - List
     - 64 entries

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
     - Only when the tenant has more than the 64 entries of the reply:
       the ``<id>/<version>`` of the last one.

The call takes the query string ``after=<id>/<version>`` and answers
with the entries after that place, which need not be an entry. Pass a
reply's ``next`` to get the rest.

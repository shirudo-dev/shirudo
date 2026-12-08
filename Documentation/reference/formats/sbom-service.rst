..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

SBOM service messages
=====================

The calls and the JSON documents of an SBOM service: the SBOM of an
image, which an operator or an image pipeline stores for its tenant,
what the backend knows of the image, and the findings of the image's
newest scan. :doc:`/operate/backend/sbom-server` describes the service
and :doc:`/operate/backend/sbom-scan` the store and the scan.

:src:`tools/backend/schema/openapi/sbom-service.yaml` gives the same calls as an OpenAPI 3.1
description, for a client generator or an API browser. This page and
the service are the reference: where the description differs from
either, the description is wrong.

Transport
---------

The service has one listener, for operators. It speaks HTTPS under TLS
1.3 with a hybrid ML-KEM key exchange. A reply with status 200 is
``application/json``.

.. list-table::
   :header-rows: 1
   :widths: 46 18 36

   * - Method and path
     - Body
     - Reply with status 200
   * - ``PUT /v1/sboms/<image_id>/<image_version>``
     - The SBOM
     - Image
   * - ``GET /v1/sboms/<image_id>/<image_version>``
     - None
     - Image
   * - ``DELETE /v1/sboms/<image_id>/<image_version>``
     - None
     - The image as it was
   * - ``GET /v1/sboms``
     - None
     - Image list
   * - ``GET /v1/sboms/<image_id>/<image_version>/findings``
     - None
     - Findings
   * - ``GET /v1/session``
     - None
     - Session, as the tree service answers it
       (:ref:`tree-service-session`), with this service's audience

Every call carries a token in its ``Authorization`` header, ``Bearer
<token>``, in the form the tree service takes
(:ref:`tree-service-token`), from the issuer and for the audience the
SBOM service's policy names. The token names the caller's tenant, which
no path and no body does. A call reads and changes the images of that
tenant only, and the image of another tenant is answered as one nobody
has, with status 404.

An image is named by its id, its version and the root hash of its
verity tree. The id and the version are in the path. The root is the
query key ``root``, which every call on one image takes, and a call
without it names the image built without verity, which has no root.
The same id and version with two roots are two images.

.. list-table::
   :header-rows: 1
   :widths: 30 26 44

   * - Query key
     - Calls
     - Value
   * - ``root=<root>``
     - ``PUT``, ``GET`` and ``DELETE`` of an image, findings
     - The image's root. Default: the image has none.
   * - ``built_at=<time>``
     - ``PUT``
     - When the image was built. Default: the time of the call.
   * - ``after=<place>``, ``limit=<n>``
     - The two lists
     - Where the list goes on and how many entries it holds, see `Image
       list`_ and `Findings`_.

A query string is ``<key>=<value>`` pairs joined by ``&``, in any
order, each key at most once. A key the call does not take refuses the
call, and so does a query string that is empty. A path and a query
string are read as they are sent, without percent-decoding, except the
two names in the ``after`` of a list of findings.

``GET /healthz`` answers status 200 and the text ``ok``, without a
token. It says that the service runs. Whether a token is one the
service takes is what ``GET /v1/session`` answers: it reads the token
and no record.

.. list-table::
   :header-rows: 1
   :widths: 12 30 58

   * - Status
     - Body
     - Meaning
   * - 200
     - A document
     - The image, list, findings or session the call asked for. A
       ``PUT`` of an image the store holds with this SBOM answers 200
       too.
   * - 400
     - ``malformed request``
     - The image's id or version is not in its form, the query string
       is not one the call takes, a ``PUT`` carries no body, or the
       SBOM is not a CycloneDX JSON document the scan could read.
   * - 401
     - ``unauthorized``
     - The call has no token, or one the service does not accept. The
       reply has the header ``WWW-Authenticate: Bearer`` and does not
       say what was wrong.
   * - 404
     - ``not found``
     - The listener has no such path, the tenant has no such image, or,
       on a ``PUT``, ``shirudo.tenant_tokens`` does not name the
       token's tenant.
   * - 405
     - ``method not allowed``
     - The path does not take the method.
   * - 408
     - ``body too slow``
     - The body did not arrive within 30 seconds.
   * - 409
     - ``another sbom``
     - ``PUT``: the store holds the image with another SBOM. The store
       is written once. Delete the image to store another SBOM for it.
   * - 413
     - ``body too large``
     - The SBOM is larger than ``limits.sbom_bytes`` of the policy, or
       a call other than ``PUT`` of an image has a body.
   * - 429
     - ``too many requests``
     - The source address is over its limit, or the service is reading
       as many SBOMs as it reads at once, 32.
   * - 429
     - ``a change is running``
     - ``PUT`` or ``DELETE``: another call is changing the same image,
       or as many changes run as ``limits.jobs`` allows. The call is
       not queued. Make it again.
   * - 503
     - ``try again later``
     - The service could not ask ClickHouse, ClickHouse holds a row the
       jobs did not write, or the job that writes the store failed or
       ran out of time.

The service checks a call in this order: path and method, the limit of
the source address, the size of the body, the token, the query string,
the image's id and version, and then the store and the tables. A reply
with a status other than 200 has a line of text for a body and no
document.

Names and values
----------------

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Value
     - Form
   * - ``<image_id>``, ``<image_version>``
     - 1 to 255 characters of ``A`` to ``Z``, ``a`` to ``z``, digits,
       ``.``, ``_``, ``~``, ``+`` and ``-`` that do not start with
       ``.``, as :doc:`/operate/backend/sbom-put` takes them. They are
       what a node reports as ``image.id`` and ``image.version``.
   * - ``<root>``
     - 64 lowercase hex digits, the root hash of the image's verity
       tree.
   * - ``<time>``
     - ``YYYY-MM-DDThh:mm:ssZ``, a time in UTC from 1970 to 2106.
   * - ``<n>`` of ``limit``
     - 1 to 9999 in decimal digits without a leading zero.
   * - Place of an image
     - ``<image_id>/<image_version>/<root>``, with ``-`` for the root
       of an image that has none.
   * - Place of a finding
     - ``<vuln_id>/<package>``, each percent-encoded: every byte but
       letters, digits, ``-``, ``_``, ``.`` and ``~`` as ``%`` and two
       hex digits. Each is 1 to 1024 bytes of text once decoded.
   * - Tenant
     - 1 to 63 bytes: a lowercase letter or a digit, then lowercase
       letters, digits, ``.``, ``_`` and ``-``.

The SBOM in a ``PUT``
---------------------

The body of a ``PUT`` is the image's SBOM, a CycloneDX JSON document,
as the tool that made it wrote it. The service stores the bytes it is
sent and parses none of them. Its job checks that they are a document
:doc:`/operate/backend/sbom-scan` reads, and one that is not is status
400. The body is at most ``limits.sbom_bytes`` of the policy, 16 MiB by
default and never more than 64 MiB.

A ``PUT`` stores the SBOM for the image and answers with the image.
The store is written once: the same SBOM again changes nothing and
answers status 200 with the image as it is, whatever ``built_at`` the
call names, and another SBOM is status 409.

Image
-----

.. code-block:: json

   {"schema": "shirudo.sbom.image/1",
    "image_id": "fleet-os",
    "image_version": "2026.11.1",
    "image_root": "a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c",
    "sbom_format": "cyclonedx-json",
    "sbom_sha256": "5b0f6a3e9d1c7b2a4f8e6d0c3b5a7f9e1d2c4b6a8f0e3d5c7b9a1f2e4d6c8b0a",
    "built_at": 1793606400,
    "state": "pending",
    "scanned_at": 0,
    "db_version": ""}

It is the image's row of ``shirudo.sbom_images``
(:doc:`/operate/backend/tables/vulns`). A reply has every member, in
this order.

.. list-table::
   :header-rows: 1
   :widths: 22 14 64

   * - Member
     - Type
     - Value
   * - ``schema``
     - String
     - ``shirudo.sbom.image/1``
   * - ``image_id``, ``image_version``
     - String
     - The image's id and version.
   * - ``image_root``
     - String
     - The image's root, empty for an image that has none.
   * - ``sbom_format``
     - String
     - ``cyclonedx-json``
   * - ``sbom_sha256``
     - String
     - The SHA-256 of the SBOM, 64 lowercase hex digits. Empty when
       ``state`` is neither ``ok`` nor ``pending``.
   * - ``built_at``
     - Number
     - When the image was built, in seconds since the epoch.
   * - ``state``
     - String
     - ``pending`` for an image the service stored and no scan has
       read. After a scan: ``ok``, or why the scan could not read the
       image, ``missing``, ``hash_mismatch``, ``parse_error`` or
       ``unsupported_format``.
   * - ``scanned_at``
     - Number
     - When the newest scan read the image, in seconds since the
       epoch. ``0`` while ``state`` is ``pending``.
   * - ``db_version``
     - String
     - The vulnerability database of that scan. Empty while ``state``
       is ``pending``.

After a ``PUT`` the image is ``pending`` until the next scan, unless a
scan has read it before: the reply then holds what that scan wrote.

Image list
----------

.. code-block:: json

   {"schema": "shirudo.sbom.images/1",
    "images": [
      {"image_id": "edge-os", "image_version": "7", "image_root": "",
       "sbom_format": "cyclonedx-json", "sbom_sha256": "0a1b...",
       "built_at": 1793606400, "state": "ok", "scanned_at": 1793610000,
       "db_version": "2026-11-02T00:00:00Z"},
      {"image_id": "fleet-os", "image_version": "2026.11.1",
       "image_root": "a3c3...", "sbom_format": "cyclonedx-json",
       "sbom_sha256": "5b0f...", "built_at": 1793606400,
       "state": "pending", "scanned_at": 0, "db_version": ""}],
    "next": "fleet-os/2026.11.1/a3c3..."}

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.sbom.images/1``
   * - ``images``
     - The tenant's images, each an image without ``schema``. They are
       in the byte order of ``image_id``, then of ``image_version``,
       then of ``image_root``, so ``1.10`` comes before ``1.9`` and the
       image without a root before those with one.
   * - ``next``
     - Only when the tenant has more images than the reply holds: the
       place of the last one.

The call takes the query string ``after=<place>`` and answers with the
images after that place, which need not be an image. Pass a reply's
``next`` to get the rest. It takes ``limit=<n>`` as well. The answer
then holds at most ``<n>`` images, and never more than the policy's
``limits.list_images``, 256 by default: a larger ``limit`` is not
refused.

Findings
--------

.. code-block:: json

   {"schema": "shirudo.sbom.findings/1",
    "image_id": "fleet-os",
    "image_version": "2026.11.1",
    "image_root": "a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c",
    "state": "ok",
    "scanned_at": 1793610000,
    "findings": [
      {"vuln_id": "CVE-2026-0001", "package": "openssl",
       "installed": "3.5.1-1", "fixed": "3.5.2-1", "severity": "HIGH"},
      {"vuln_id": "CVE-2026-0002", "package": "zlib1g",
       "installed": "1:1.3.dfsg-3", "fixed": "", "severity": "MEDIUM"}],
    "next": "CVE-2026-0002/zlib1g"}

.. list-table::
   :header-rows: 1
   :widths: 22 14 64

   * - Member
     - Type
     - Value
   * - ``schema``
     - String
     - ``shirudo.sbom.findings/1``
   * - ``image_id``, ``image_version``, ``image_root``
     - String
     - The image, as in an image.
   * - ``state``, ``scanned_at``
     - String, number
     - The image's state and the time of its newest scan, as in an
       image.
   * - ``findings``
     - Array
     - What that scan found, in the byte order of ``vuln_id`` and then
       of ``package``. Empty for an image whose ``state`` is not
       ``ok``.
   * - ``findings[].vuln_id``
     - String
     - The advisory.
   * - ``findings[].package``
     - String
     - The package the advisory is in.
   * - ``findings[].installed``
     - String
     - The version of the package the image has.
   * - ``findings[].fixed``
     - String
     - The version that fixes it, empty while there is none.
   * - ``findings[].severity``
     - String
     - The severity the scan's database gives, as ``HIGH``.
   * - ``next``
     - String
     - Only when the scan has more findings than the reply holds: the
       place of the last one.

The findings are the rows of ``shirudo.sbom_vulns`` for the tenant, the
image's SBOM and the image's newest scan. An image no scan has read,
and one a scan could not read, has a state and no findings. The call
is status 404 only when the tenant has no such image.

The call takes ``after=<place>`` and ``limit=<n>`` as the image list
does, with the place of a finding. An image may have a package at two
versions, and so two findings with one ``vuln_id`` and ``package``. A
reply never parts them: it ends with every finding of its last pair,
and may hold more than ``<n>`` by those. Without ``limit``, and with a
larger one, a reply holds the policy's ``limits.list_findings``, 1024
by default, and those.

Deleting an image
-----------------

A ``DELETE`` removes the image from the store and then its row from
``shirudo.sbom_images``, and answers with the image as it was. The
findings of its scans stay in ``shirudo.sbom_vulns`` until that table's
retention removes them, and no call reads them once the image is gone.
The image can be stored again afterwards, with another SBOM too.

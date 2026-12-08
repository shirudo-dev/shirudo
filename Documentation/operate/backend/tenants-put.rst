..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Load the tenant tokens
======================

Every node of a tenant holds the tenant's token in its config image
(:doc:`enroll-server`, "Make a tenant token"). The enrollment service
knows the token by its digest in its policy. The other parts of the
backend find a token's tenant in ``shirudo.tenant_tokens``, and
:src:`tools/backend/jobs/tenants-put` loads that table from the same
policy file. It is POSIX shell around ``clickhouse-client``, with
:src:`tools/backend/jobs/tenants-rows.py` to read the file, so the host
that runs it needs ``python3`` and ``clickhouse-client``.

Run it each time you change the tenants of the policy, beside the
restart of the enrollment service.

1. Check the policy against the digests already loaded, which loads
   nothing:

   .. code-block:: console

      $ jobs/tenants-put --check policy.json

2. Load it:

   .. code-block:: console

      $ jobs/tenants-put policy.json
      tenants-put: acme 4e5d0d1c…: loaded
      tenants-put: umbrella 9a3f07b2…: already loaded
      tenants-put: loaded digests: 1

   The job prints each digest whole; they are shortened here.

``-`` in place of the file reads standard input.

What a load does
----------------

The rows the job loaded, those whose ``source`` is ``policy``, follow
the file. A digest the file names is loaded under its tenant, and one
loaded before that the file no longer names is put again with
``removed`` set: a node that still holds that token is no longer known
by it. To replace a token, give the tenant both digests, load, roll out
the image with the new token, then drop the old digest and load again.

A row whose ``source`` is ``operator`` is a token the tree service
made for an operator (:doc:`tree-server`, "Make a tenant token"), and
the job neither removes nor rewrites it, whatever the file says.
When the file names the digest of such a token under its tenant, the
job reports it as ``already loaded`` and the row stays the operator's.

A tenant of the file may name no token, with an empty ``tokens`` or
without the key. The job then loads nothing for it and removes the
digests the file named for it before.

A digest is one tenant's for good. A file that names a digest under
another tenant than the one it was loaded under, even after it was
removed, is refused whole: two tenants that drew the same token, or a
token moved between tenants, would let a node's data be read under the
wrong tenant.

The job reads ``tenants`` alone and leaves the other keys of the policy
to the enrollment service. The token itself is in no file the job
reads and in no table.

What it refuses
---------------

The job refuses the whole file, with status 1 and a message, when:

- it is not UTF-8 JSON, or not an object with the object ``tenants``;
  or an object has a key twice;
- ``tenants`` names no tenant or more than 1024;
- a tenant's name is not a lowercase letter or digit and up to 62 of
  ``a-z``, ``0-9``, ``.``, ``_`` and ``-``;
- a tenant is not an object, has a key other than ``tokens``,
  ``aws_accounts`` and ``eks``, or has ``tokens`` that are not a list;
- a digest is not 64 lowercase hex digits, or two tenants name it;
- a digest was loaded under another tenant, or is another tenant's
  operator token;
- a digest is an operator token that its operator retired.

Exit status
-----------

0 when the table follows the file, or the file is checked with
``--check``; 1 when the file is refused or the load fails; 2 for wrong
usage. The digests go in with one insert, so a load either changes the
table whole or not at all.

Connection
----------

As :src:`tools/backend/jobs/tree-ingest`, the job runs
``clickhouse-client`` or the command ``CLICKHOUSE_CLIENT`` names. Its user
needs ``SELECT`` and ``INSERT`` on ``shirudo.tenant_tokens``.

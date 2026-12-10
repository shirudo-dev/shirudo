..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Remove an image's SBOM
======================

:src:`tools/backend/jobs/sbom-delete` removes one image from the store
that :doc:`sbom-put` writes and :doc:`sbom-scan` reads. It is POSIX
shell, with :src:`tools/backend/jobs/sbom-rows.py` to check the image's
key, so the host that runs it needs ``python3`` and, for a store in S3,
the AWS command line ``aws``.

The SBOM service runs the job for a ``DELETE`` and then removes the
image's row (:doc:`sbom-server`). By hand, the two steps are:

1. Remove the image from the store, under the tenant and the key it was
   stored with:

   .. code-block:: console

      $ jobs/sbom-delete --store s3://fleet-sboms --tenant acme --image-id fleet-os \
          --image-version 2026.11.1 \
          --image-root a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c
      sbom-delete: acme/fleet-os/2026.11.1/a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c: removed, if the store held it

2. Remove the image's row, which the job leaves in place:

   .. code-block:: sql

      DELETE FROM shirudo.sbom_images
      WHERE tenant = 'acme' AND image_id = 'fleet-os'
            AND image_version = '2026.11.1'
            AND image_root = 'a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c';

   Until then the nodes on the image keep the findings of its last scan,
   marked stale once that scan is older than ``sbom_stale_seconds``.

Options
-------

.. list-table::
   :header-rows: 1

   * - Option
     - Value
   * - ``--store <url>``
     - ``file://<directory>`` or ``s3://<bucket>[/<prefix>]``, the store
       :doc:`sbom-scan` reads; ``SBOM_STORE`` in its place.
   * - ``--tenant <tenant>``
     - The tenant the image was stored for, or ``-`` for no tenant, the
       default. The job does not ask ``shirudo.tenant_tokens`` whether
       the tenant is known.
   * - ``--image-id <id>``, ``--image-version <version>``
     - The image's id and version: 1 to 255 characters of
       ``[A-Za-z0-9._~+-]`` that do not start with a dot.
   * - ``--image-root <root>``
     - The root hash of the image's verity tree, 64 lowercase hex
       digits. Left out or empty for an image built without verity,
       stored under ``-``.

What it removes
---------------

The image's directory,
``<tenant or ->/<image_id>/<image_version>/<image_root or ->/``, with
everything in it. ``image.json`` goes first, and a scan reads an image
only where it finds that file, so a scan running meanwhile sees the
image whole or not at all. The job removes no other image: another
build of the version, under another root, stays, and so does the same
key under another tenant.

The tenant and the key are checked as :doc:`sbom-put` checks them before
anything is removed, so that a key cannot name a directory the put job
would not have written. One out of form leaves the store as it was, with
status 4.

An image the store does not hold is no error: the job exits with status
0. In a ``file://`` store it says ``not in the store``. S3 answers the
removal of an object that is not there like any other, so for an
``s3://`` store the job cannot say whether the store held the image.

The job reads and writes no table. The image's row in
``shirudo.sbom_images`` stays, and its findings in ``shirudo.sbom_vulns``
leave with that table's TTL of seven days. A scan that read the image
before the job removed it loads the row once more.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 12 88

   * - Status
     - Meaning
   * - 0
     - The store does not hold the image: the job removed it, or it was
       not there.
   * - 1
     - The store could not be read or written.
   * - 2
     - Wrong usage.
   * - 4
     - The tenant or the image's key is not in its form.

Connection
----------

For an ``s3://`` store it runs ``aws s3 rm``, once for ``image.json``
and once with ``--recursive`` for what is left under the image's prefix,
with the credentials and region of AWS's own environment and
configuration. ``S3_CLIENT`` names another command with its options,
split at spaces, as for :doc:`sbom-scan`. Its user needs to delete the
store's objects. It does not connect to ClickHouse.

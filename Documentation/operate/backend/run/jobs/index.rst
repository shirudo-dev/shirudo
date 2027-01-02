..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

Jobs
====

The status checks compare each record with the tree its node follows,
and ``node_vulns`` takes a node's packages from the SBOM of the image it
booted. The jobs of :src:`tools/backend/jobs/` load the trees, store and
scan the SBOMs, and load the labels, tenants, key enrollments and
shields you give the backend. Run :doc:`tenants-put <tenants-put>`
before the first job that names a tenant.

.. list-table::
   :header-rows: 1

   * - Job
     - Input
     - Writes
     - When it runs
   * - :doc:`tree-ingest <tree-ingest>`
     - The segments of a upatch tree and the snapshots they name as
       ``shirudo bpm tree show --walk --snapshots`` prints them, from a
       run of that command or a stored output
     - ``shirudo.tree_pubs``, ``shirudo.tree_ops``,
       ``shirudo.upatch_fixes``, ``shirudo.tree_snapshots``
     - A timer, every minute or so for each tree, or the registry's push
       notification for the tree's repository
   * - :doc:`sbom-scan <sbom-scan>`
     - The SBOM store, one directory per image
     - ``shirudo.sbom_images``, ``shirudo.sbom_vulns``
     - A daily timer, after Trivy's database is updated, and
       ``sbom-put --scan`` when the image pipeline stores a new image
   * - :doc:`sbom-put <sbom-put>`
     - The CycloneDX JSON SBOM of one image, with its tenant,
       ``image_id``, ``image_version`` and ``image_root``
     - The image's directory in the SBOM store, ``image.json`` and
       ``sbom.cdx.json``
     - The image pipeline, for each image it builds, unless the pipeline
       writes the store's layout itself
   * - :doc:`labels-put <labels-put>`
     - A JSON file of one tenant's label sets
     - ``shirudo.label_sets``
     - By hand, or from the pipeline that builds the config images, after
       each change of the labels
   * - :doc:`tenants-put <tenants-put>`
     - Tenant names, as arguments
     - ``shirudo.tenants``
     - By hand, before the first job that names a tenant
   * - :doc:`enroll-put <enroll-put>`
     - A JSON file of the attestation keys a builder created, one binding
       per key
     - ``shirudo.nodes``, ``shirudo.enrollments``
     - By hand for a builder's records, or from an enrollment service for
       each key it enrolls, before or after the node's first keepalive
   * - :doc:`shields-put <shields-put>`
     - The shield catalog that :src:`tools/put-shields` writes
     - ``shirudo.shield_catalog``
     - By hand, after :src:`tools/put-shields` has pushed the shields

.. toctree::
   :titlesonly:

   tree-ingest
   sbom-scan
   sbom-put
   labels-put
   tenants-put
   enroll-put
   shields-put

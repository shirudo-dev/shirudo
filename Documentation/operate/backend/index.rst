..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: Operators, SecOps

Backend
=======

The pages of :doc:`/operate/integrations/index` describe export targets
shirudo can use and alert on. This section describes a reference
backend, which checks every keepalive's TPM quote and compares what each
target reports with the upatch tree it follows. It lives in
:src:`tools/backend/`: an OpenTelemetry Collector configuration, a
ClickHouse schema, the jobs that load trees and software bills of
materials (SBOMs), and their tests. It is also what the end-to-end tests
of shirudo itself run against, at the scale of many nodes and many
upatches, which validates the event structure and the workflows with a
working backend.

A target sends its keepalive only to the collector it is configured with
and does not depend on the backend. The backend makes it possible to
test many nodes and to validate resource requirements. Start from it and
adapt retention, access control, sizing and features for your
deployment.

What it does
------------

Figure 1 shows the parts of the backend, which the paragraphs below
follow from a target to xtop.

.. figure:: /images/operate-backend-architecture.svg
   :alt: A target runs shirudo status --otel and upatch map --all from
         systemd timers and sends keepalives and map exports to the
         OpenTelemetry Collector, configured by otelcol.yaml, which
         writes them to otel_logs and otel_metrics_* in ClickHouse.
         shirudo-quote-check, as the function tpm_quote_check, checks
         each keepalive into keepalive, keepalive_latest, rejected and
         boot_first, which feed node_status every minute and node_vulns
         every 5 minutes. Jobs load the reference tables, each from the
         input named on its arrow: tree-ingest from an OCI registry
         through bpm tree show, sbom-put and sbom-scan from CycloneDX
         SBOMs and an advisory database, labels-put, tenants-put,
         enroll-put, shields-put and put-shirudo-build. The reference
         tables feed node_status and node_vulns too. xtop reads
         ClickHouse over HTTP on port 8123.

   Figure 1. The parts of the backend: what targets send, what the jobs
   load, and where ``node_status`` and ``node_vulns`` are computed.

Once a minute ``shirudo status --otel`` on a target sends a keepalive,
and the OpenTelemetry Collector writes it to ClickHouse. There a
materialized view checks the keepalive's TPM quote with
``shirudo-quote-check``, installed as the ClickHouse function
``tpm_quote_check``, and keeps the record or the reason it was refused.
A node is known by the name of its attestation key, never by the host
name it claims, and its records are ordered by the quote's clock. The
keepalive of a target with ``tpm.mode = none`` carries the signature of
its node key in place of a quote. A second view checks it with the
function ``node_signature_check`` against the key ``shirudo.node_keys``
holds, and the node is known by the ID of that key. Each
accepted record updates the tables that hold every node's newest record
and the first tamper total of its boot. The collector writes the
targets' OTLP metrics to type-specific MergeTree tables in the ``otel``
database, without a quote check.

``node_status``, refreshed every minute, says for every node whether it
is healthy, unhealthy or stale, with one line per check: the record is
fresh, the target reports no problem, its mask and roots match the
tree, it is at the head of the tree or still within the time a rollout
may take, the upatches it has loaded are from the published tree, and
its outcomes match the results expected of the node. ``node_vulns``,
refreshed every 5 minutes, says which advisories affect each node's
image and kernel and whether a published upatch shields it.

The :doc:`jobs <run/jobs/index>` load the trees, the SBOM findings and
the input you give the backend. ``tree-ingest`` loads every publication
of a upatch tree through ``shirudo bpm tree show``, which verifies it as
a target does, and the ``fixes`` its operations carry. ``sbom-scan`` has
a matcher find the advisories that affect the packages of each image's
SBOM, which the image pipeline stores, itself or with ``sbom-put``.
``tenants-put``, ``enroll-put``, ``labels-put`` and ``shields-put`` load
the tenants, the attestation keys a builder created in TPMs, the labels
you give the nodes and the shields available to append to a tree. xtop,
a terminal view on an operator's host, shows the nodes, the upatches of
the trees and their rollout, and the SBOM findings and images.

``shirudo-quote-check`` and ``shirudo bpm tree show`` come with the
operator package, :doc:`/reference/cli/quote-check` and
:doc:`/reference/cli/bpm-tree-show` describe them. A pass of the quote
check says that the body is what one key signed, not that the key lives
in a genuine TPM, so every node reads ``untrusted`` until you enroll its
key (:doc:`run/maintain`) and insert ``enrolled`` for its ``ak_name`` into
``shirudo.nodes``. Neither shows that the body is true. Root on a target
can have its TPM quote a body it wrote, so ``healthy`` is the target's
own account until ``shirudo attest verify`` confirms it (:ref:`R17
<tm-r17>` of :doc:`/security/threat-model`).

Files
-----

.. list-table::
   :header-rows: 1

   * - Path
     - Purpose
   * - :src:`tools/backend/otelcol.yaml`
     - Collector configuration: OTLP over HTTPS in, logs and metrics to
       the ``otel`` database.
   * - :src:`tools/backend/clickhouse/tpm_quote_check_function.xml`
     - Declares the ``tpm_quote_check`` and ``node_signature_check``
       functions over the ``shirudo-quote-check`` program.
   * - :src:`tools/backend/sql/`
     - The schema, loaded in the order of the file names, and
       ``apply-retention.sh``, which sets how long ``shirudo.keepalive``
       keeps a record and ``shirudo.boot_first`` a boot.
   * - :src:`tools/backend/jobs/tree-ingest`
     - Loads every segment of a upatch tree into the reference tables.
   * - :src:`tools/backend/jobs/labels-put`
     - Loads the labels the operator gives the nodes, out of band
       (:doc:`run/jobs/labels-put`).
   * - :src:`tools/put-shirudo-build`
     - Allows builds of shirudo, by ``version_id`` or binary, in
       ``shirudo.expected_builds`` (:doc:`run/maintain`).
   * - :src:`tools/backend/jobs/tenants-put`
     - Adds the tenants the backend files rows under
       (:doc:`run/jobs/tenants-put`).
   * - :src:`tools/backend/jobs/enroll-put`
     - Enrolls the attestation keys a builder created in TPMs, from its
       records (:doc:`run/jobs/enroll-put`).
   * - :src:`tools/backend/jobs/shields-put`
     - Loads the shields that :src:`tools/put-shields` pushed, as
       available to append to a tree (:doc:`run/jobs/shields-put`).
   * - :src:`tools/backend/jobs/sbom-put`
     - Stores the CycloneDX SBOM of an image in the SBOM store, for an
       image pipeline to call (:doc:`run/jobs/sbom-put`).
   * - :src:`tools/backend/jobs/sbom-scan`
     - Scans the SBOM of every image in the SBOM store and loads the
       outcome into ``sbom_images`` and ``sbom_vulns``.
   * - :src:`tools/backend/jobs/job.sh`, :src:`tools/backend/jobs/common.py`
     - What the jobs share and read from their own directory: a job is
       installed with both and with its ``*-rows.py``.
   * - :src:`tools/backend/test/`
     - The SQL tests and their runner, ``test/run.sh``
       (:ref:`testing-backend`).
   * - :src:`tools/xtop/`
     - A terminal view of the nodes, over ``node_status``,
       ``latest`` and ``node_vulns``, of the upatches of the trees and
       their rollout, and of the SBOM findings and images
       (:doc:`read/xtop`).

Next steps
----------

- :doc:`run/index` to set up the ClickHouse server, the quote check and
  the collector, run the jobs and maintain the tables
- :doc:`read/index` for node status and its checks, the nodes exposed to
  advisories, and xtop
- :doc:`tables/index` for how a keepalive moves through the tables, what
  they cost, and every table of the schema

.. toctree::
   :hidden:

   run/index
   read/index
   tables/index

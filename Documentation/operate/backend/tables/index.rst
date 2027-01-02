..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

Schema reference
================

How the tables connect and what they cost.

What a keepalive is
-------------------

Once a minute ``shirudo status --otel`` sends one OTLP log record with
the event name ``shirudo.keepalive``. Its body is a compact JSON object,
sent as a string, and its only attribute, ``shirudo.quote``, is a TPM
quote over the SHA-256 of that string:

.. code-block:: none

   attest=<base64 TPMS_ATTEST>;sig=<base64 TPMT_SIGNATURE>;ak=<base64 TPMT_PUBLIC>

A node is known by the name of its attestation key, ``ak_name``, never
by the host name it claims, and its records are ordered by the quote's
``reset_count`` and ``clock``, never by a wall clock.

How a keepalive moves through the schema
----------------------------------------

A keepalive that a target sends enters the backend at
:table:`otel.otel_logs`, is checked once on its way into
:table:`checked`, and from there fans out on insert to
:table:`keepalive`, :table:`rejected`, :table:`nodes`,
:table:`keepalive_latest` and :table:`boot_first`. Refreshed views then
build :table:`node_ops`, :table:`history_contradictions` and
:table:`node_status` every minute and :table:`node_vulns` every 5
minutes, as Figure 1 shows.

Metrics bypass quote checking and land directly in
``otel.otel_metrics_sum``, ``otel.otel_metrics_gauge``,
``otel.otel_metrics_histogram``,
``otel.otel_metrics_exponential_histogram`` or
``otel.otel_metrics_summary``.

.. figure:: /images/operate-backend-flow.svg
   :alt: otel.otel_logs feeds checked through the check of a quote
         or of a node key's signature. On
         insert, checked writes the refused records to rejected and the
         accepted ones to nodes, keepalive, boot_first and
         keepalive_latest, and node_ops writes node_sets. Refreshed
         views write boot_first from keepalive_latest every hour;
         node_ops and history_contradictions every minute, each from the
         other, keepalive_latest and tree_ops; node_status every minute
         from nodes, rejected, boot_first, keepalive_latest, tree_pubs,
         tree_ops, node_ops, node_sets and history_contradictions; and
         node_vulns every 5 minutes from nodes, keepalive_latest,
         tree_ops, node_ops, node_status, sbom_images, sbom_vulns and
         kernel_vulns. A legend gives the color of each kind of table:
         Null engine, stored, reference, derived and read by the UI.

   Figure 1. The tables of the backend and the views between them,
   solid where a view writes on insert and dashed where it is refreshed.
   Where lines join, every table before the join feeds every table after
   it.

Where the bytes go
------------------

The table below is for a reference fleet of 10,000 nodes that send one
keepalive a minute and follow one tree of 65,000 operations, with 50
SBOMs of 500 findings each. :table:`keepalive` is counted at its default
retention of one hour; it grows by about 2.9 GB a day of retention at
this fleet.

At the default map-export interval of 60 seconds, one metric data point
per node per export adds about 600,000 rows per hour at that fleet size.

.. clickhouse-sizes::

:table:`node_ops` has no TTL and keeps a row for every tree operation
each node reaches, so it grows with every operation published. Its row
in the table above is for 65,000 operations.

Tables
------

Every table of :src:`tools/backend/sql/`, one page per file. The engine,
key, TTL and columns of each table, and the views that write, fire on
and read it, are read from the schema when the documentation is built;
the pages add only what the schema cannot say. A table the schema has
and these pages do not document, or a column either side lacks, fails
the build.

.. toctree::
   :maxdepth: 1

   ingest
   reference
   latest
   status
   vulns

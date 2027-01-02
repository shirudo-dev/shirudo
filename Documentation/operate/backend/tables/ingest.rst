..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Ingest
======

Keepalives enter otel.otel_logs, where checked_mv verifies each record's
TPM quote, gives it the tenant its key enrolled into and routes it to the
audit store or reject log. checked_signed_mv does the same for a record
a node key signed, which a target with ``tpm.mode = none`` sends. Metrics
enter the type-specific tables under otel directly.

Schema: :src:`tools/backend/sql/10-ingest.sql`, and checked_mv and
checked_signed_mv in :src:`tools/backend/sql/25-checked.sql`, after the
reference tables they read.

Views, functions and jobs
-------------------------

``shirudo.checked_mv``
   materialized view, on insert.

   Splits the quote with a regex, calls tpm_quote_check(attest, sig, ak,
   sha256(body)) once per record and writes the parsed JSON answer to
   checked, with the tenant its key enrolled into in enrollments, or
   none for a key that has not enrolled. It takes every keepalive but
   one with a shirudo.signature and no quote.

``shirudo.checked_signed_mv``
   materialized view, on insert.

   Takes a keepalive with a shirudo.signature and no quote. Splits the
   signature with a regex, looks the key ID it names up in node_keys and
   calls node_signature_check(public_key, boot, seq, sig, sha256(body))
   once per record, with an empty public_key for an ID node_keys does
   not hold. Writes the answer to checked with signed_by node_key, under
   the ID the checker computed from the key and the tenant of that key.
   An answer for another ID than the row's is refused as unknown_key.

``shirudo.keepalive_mv``
   materialized view, on insert.

   Writes the accepted rows of checked to keepalive.

``shirudo.rejected_mv``
   materialized view, on insert.

   Writes the refused rows of checked to rejected, with reject as reason.

``tpm_quote_check()``
   executable_pool UDF, clickhouse/tpm_quote_check_function.xml.

   Runs shirudo-quote-check (pool of 4). Returns one JSON line: ok, reason,
   ak_name, ak_public, reset_count, clock.

``node_signature_check()``
   executable_pool UDF, clickhouse/tpm_quote_check_function.xml.

   Runs shirudo-quote-check --signature (pool of 4). Returns one JSON
   line: ok, reason, node_key, boot, seq.

otel.otel_logs
--------------

.. clickhouse-table:: otel.otel_logs
   :kind: null
   :written-by: otelcol-contrib, configured by :src:`tools/backend/otelcol.yaml`
   :row-size: 0 B stored. About 2 KB per record on the wire (body about 0.9
      KB plus quote).
   :scale: One record per node per minute, passing through: 10,000 nodes
      make about 170 inserts per second.
   :reference: 0 B
   :bytes: 0

   Landing table for the OpenTelemetry Collector's ClickHouse exporter. It
   stores no row; it exists so the exporter has a target and checked_mv
   has a source.

   - The columns match what the exporter inserts. Only Timestamp,
     ResourceAttributes['host.name'], LogAttributes['shirudo.quote'], Body
     and EventName are used.
   - Log records with any other event name are dropped.

   :Timestamp: Becomes checked.time.
   :TraceId, SpanId, TraceFlags: OTLP trace context. Unused.
   :SeverityText, SeverityNumber: Unused.
   :ServiceName: Unused.
   :Body: The keepalive body: a compact JSON string that the quote signs.
   :ResourceSchemaUrl, ScopeSchemaUrl, ScopeName, ScopeVersion: Unused.
   :ResourceAttributes: host.name is taken from here.
   :ScopeAttributes: Unused.
   :LogAttributes: shirudo.quote: attest=...;sig=...;ak=... (base64 TPM
      structures).
   :EventName: Must be shirudo.keepalive.

OTLP metric samples
-------------------

The collector writes metric data points directly to one table for each
OTLP metric type. Metrics do not carry a TPM quote. The
resource attributes include the host name the target claims. The
metric record does not carry the TPM attestation key from a keepalive.

All five tables have a one-hour TTL on ``TimeUnix``. ClickHouse removes
expired rows during merges. The exporter stores numeric data point
values as ``Float64``; this can round large integer counters.

otel.otel_metrics_sum
---------------------

.. clickhouse-table:: otel.otel_metrics_sum
   :written-by: otelcol-contrib, configured by :src:`tools/backend/otelcol.yaml`
   :ttl: One hour.
   :row-size: About 100 B per data point (estimate).
   :scale: One row per OTLP sum data point. At 10,000 nodes, one point per
      node a minute is 600,000 rows per hour.
   :reference: About 60 MB for that reference fleet (estimate).
   :bytes: 60000000

   Sum metrics, including the monotonic cumulative counters emitted by
   the current map decoders. Query adjacent cumulative samples to
   calculate increments or rates; summing the samples over time
   overcounts.

   :ResourceAttributes: Resource identity, including the host name claimed by the target.
   :ResourceSchemaUrl: Resource schema URL.
   :ScopeName, ScopeVersion, ScopeAttributes, ScopeDroppedAttrCount, ScopeSchemaUrl: Instrumentation scope metadata.
   :ServiceName: Resource service name.
   :MetricName, MetricDescription, MetricUnit: Metric metadata.
   :Attributes: Data point attributes.
   :StartTimeUnix: Start time of the metric stream.
   :TimeUnix: Time of the sample.
   :Value: Integer or floating point value represented as Float64.
   :Flags: OTLP data point flags.
   :Exemplars: Exemplars associated with this data point.
   :AggregationTemporality: Delta or cumulative aggregation temporality.
   :IsMonotonic: Whether the sum is monotonic.

otel.otel_metrics_gauge
-----------------------

.. clickhouse-table:: otel.otel_metrics_gauge
   :written-by: otelcol-contrib, configured by :src:`tools/backend/otelcol.yaml`
   :ttl: One hour.
   :row-size: Varies with resource and data point attributes.
   :scale: Gauge data points per map export.
   :reference: No current map decoder emits a gauge.
   :bytes: 0

   Gauge metrics.

   :ResourceAttributes: Resource identity, including the host name claimed by the target.
   :ResourceSchemaUrl: Resource schema URL.
   :ScopeName, ScopeVersion, ScopeAttributes, ScopeDroppedAttrCount, ScopeSchemaUrl: Instrumentation scope metadata.
   :ServiceName: Resource service name.
   :MetricName, MetricDescription, MetricUnit: Metric metadata.
   :Attributes: Data point attributes.
   :StartTimeUnix: Start time of the metric stream.
   :TimeUnix: Time of the sample.
   :Value: Integer or floating point value represented as Float64.
   :Flags: OTLP data point flags.
   :Exemplars: Exemplars associated with this data point.

otel.otel_metrics_histogram
---------------------------

.. clickhouse-table:: otel.otel_metrics_histogram
   :written-by: otelcol-contrib, configured by :src:`tools/backend/otelcol.yaml`
   :ttl: One hour.
   :row-size: Varies with resource and data point attributes and bucket count.
   :scale: Histogram data points per map export.
   :reference: No current map decoder emits a histogram.
   :bytes: 0

   Explicit-bucket histogram metrics.

   :ResourceAttributes: Resource identity, including the host name claimed by the target.
   :ResourceSchemaUrl: Resource schema URL.
   :ScopeName, ScopeVersion, ScopeAttributes, ScopeDroppedAttrCount, ScopeSchemaUrl: Instrumentation scope metadata.
   :ServiceName: Resource service name.
   :MetricName, MetricDescription, MetricUnit: Metric metadata.
   :Attributes: Data point attributes.
   :StartTimeUnix: Start time of the metric stream.
   :TimeUnix: Time of the sample.
   :Count: Number of observations.
   :Sum: Sum of observations.
   :BucketCounts, ExplicitBounds: Histogram bucket counts and bounds.
   :Exemplars: Exemplars associated with this data point.
   :Flags: OTLP data point flags.
   :Min, Max: Minimum and maximum observations when present.
   :AggregationTemporality: Delta or cumulative aggregation temporality.

otel.otel_metrics_exponential_histogram
---------------------------------------

.. clickhouse-table:: otel.otel_metrics_exponential_histogram
   :written-by: otelcol-contrib, configured by :src:`tools/backend/otelcol.yaml`
   :ttl: One hour.
   :row-size: Varies with resource and data point attributes and bucket count.
   :scale: Exponential histogram data points per map export.
   :reference: No current map decoder emits an exponential histogram.
   :bytes: 0

   Exponential histogram metrics.

   :ResourceAttributes: Resource identity, including the host name claimed by the target.
   :ResourceSchemaUrl: Resource schema URL.
   :ScopeName, ScopeVersion, ScopeAttributes, ScopeDroppedAttrCount, ScopeSchemaUrl: Instrumentation scope metadata.
   :ServiceName: Resource service name.
   :MetricName, MetricDescription, MetricUnit: Metric metadata.
   :Attributes: Data point attributes.
   :StartTimeUnix: Start time of the metric stream.
   :TimeUnix: Time of the sample.
   :Count: Number of observations.
   :Sum: Sum of observations.
   :Scale: Exponential bucket scale.
   :ZeroCount: Observations in the zero bucket.
   :PositiveOffset, PositiveBucketCounts, NegativeOffset, NegativeBucketCounts: Positive and negative exponential bucket offsets and counts.
   :Exemplars: Exemplars associated with this data point.
   :Flags: OTLP data point flags.
   :Min, Max: Minimum and maximum observations when present.
   :AggregationTemporality: Delta or cumulative aggregation temporality.

otel.otel_metrics_summary
-------------------------

.. clickhouse-table:: otel.otel_metrics_summary
   :written-by: otelcol-contrib, configured by :src:`tools/backend/otelcol.yaml`
   :ttl: One hour.
   :row-size: Varies with resource and data point attributes and quantile count.
   :scale: Summary data points per map export.
   :reference: No current map decoder emits a summary.
   :bytes: 0

   Summary metrics.

   :ResourceAttributes: Resource identity, including the host name claimed by the target.
   :ResourceSchemaUrl: Resource schema URL.
   :ScopeName, ScopeVersion, ScopeAttributes, ScopeDroppedAttrCount, ScopeSchemaUrl: Instrumentation scope metadata.
   :ServiceName: Resource service name.
   :MetricName, MetricDescription, MetricUnit: Metric metadata.
   :Attributes: Data point attributes.
   :StartTimeUnix: Start time of the metric stream.
   :TimeUnix: Time of the sample.
   :Count: Number of observations.
   :Sum: Sum of observations.
   :ValueAtQuantiles: Quantiles and their values.
   :Flags: OTLP data point flags.

shirudo.checked
---------------

.. clickhouse-table:: shirudo.checked
   :kind: null
   :written-by: tests, which insert here directly
   :row-size: 0 B stored.
   :scale: Same rate as otel_logs. Each row costs one tpm_quote_check or
      node_signature_check call (a pool of 4 processes each).
   :reference: 0 B
   :bytes: 0

   One row per keepalive, accepted or not, with the checker's answer and
   every body field split into its own column. The body fields and
   order_key/reject are DEFAULT expressions, so a test can insert just the
   first twelve columns and get the same row a real record would.

   - order_key = reset_count << 40 \| clock. That leaves 24 bits for
     reset_count and 40 for clock; a record outside that range is rejected
     as clock_range. A node key counts its boots from 2^31, so the
     reset_count of a record with signed_by node_key goes in without
     that bit, and one below 2^31 is rejected as clock_range too.
   - reject is computed in order: checker failure (bad_signature,
     body_mismatch, malformed, unknown_key), then schema, then
     clock_range. Empty means accepted.
   - A record with signed_by node_key holds what the signature gives in
     the columns of a quote: quote is the shirudo.signature, ak_name the
     ID of the node key, ak_public the node key, reset_count its boot
     count and clock the number of the keepalive in its boot. The ID has
     64 hex digits and the name of an attestation key 68, so the two
     never name the same node.

   :received: When the backend received the record. Freshness (check 2) and
      retention count from it.
   :time: The OTLP Timestamp the target put on the log record. Not trusted for
      ordering.
   :host_name: host.name resource attribute: what the node claims to be called. Not
      an identity.
   :quote: The shirudo.quote attribute as sent, or the shirudo.signature.
   :body: The JSON body as sent.
   :ok: 1 when tpm_quote_check accepted the quote, or node_signature_check
      the signature.
   :reason: The checker's reason on failure.
   :ak_name: Attestation key name, or the ID of the node key, from the checker.
   :ak_public: Public area of the attestation key, from the checker, or the node
      key from node_keys. Goes only to nodes.
   :reset_count: TPM reset counter from the quote, or the boot count from the
      signature.
   :clock: TPM clock from the quote, or the number of the keepalive in its
      boot from the signature.
   :signed_by: tpm for a record an attestation key quoted, node_key for one a
      node key signed. A test inserting here gets tpm.
   :tenant: The tenant the record is filed under, as checked_mv decides. Empty
      for a key in no tenant; a test inserting here leaves it empty.
   :schema: Body schema. Must be shirudo.keepalive/1 or 1.x, else the record is
      rejected as schema.
   :boot_id: Identifies the boot that sent the record. Tamper baselines in
      boot_first are per boot.
   :version_id: Build identifier of the shirudo binary: SHA-256 over its git commit
      (with -dirty), config.mk and Makefile.shirudo. Printed by shirudo
      version --version-id. Check 3 requires it to be in expected_builds.
   :config_root: Digest of the node's configuration. One of the keys that groups peers
      for check 7.
   :kernel_release: Running kernel, for example ``7.4.2``. Groups peers
      (check 7) and is matched against kernel_vulns via kver().
   :image_id: OS image the node says it booted. Joins to sbom_images.
   :image_version: Version of that image.
   :image_root: Verity root of the image. When it matches the SBOM's
      root, the binding is verified.
   :verdict: The node's own overall verdict. Check 3 requires ok.
   :cond: Condition pairs, two bits each. Check 3 requires the low eight pairs
      to read 0x5555 (all OK).
   :flags: Bits 0 to 3 are faults and fail check 3 (bit 2: outcomes file
      damaged, bit 3: tamper counters unreadable). Bit 4: sync in progress.
      Bit 5: snapshot unsettled.
   :tamper: Tamper counters. Their sum must not rise within a boot (check 3).
      Empty when unreadable.
   :tree_id: The upatch tree the node follows. NULL means no tree, and
      checks 4 to 7 are skipped.
   :generation: Publication generation of the tree the node has seen.
   :base_seq: The record's window starts after this operation seq (exclusive).
   :last_seq: Last operation the node has applied (inclusive end of the window).
   :base_root: Hash-chain root at base_seq, 64 hex digits.
   :join_seq: The seq the node joined its tree at through a snapshot, NULL for a node
      that walked the tree from seq 0. Check 7 compares base_root only among nodes of
      the same join_seq.
   :projection_root: Hash-chain root after last_seq. Check 4 refolds the tree to reproduce
      it.
   :mask: Base64, two bits per operation in the window: 1 applied, 2 selector
      did not match, 3 attach module not loaded, 0 not reached. Decoded by
      mask_code().
   :set_sha256: Hash of the upatch set the node has loaded. Check 6 recomputes it.
   :count: Number of upatches loaded. Shown as loaded in node_status.
   :not_ok: Reported by the node and stored. No check reads it.
   :order_key: reset_count << 40 \| clock. The TPM's own ordering, or the node
      key's, never a wall clock.
   :reject: Empty if accepted, else malformed, bad_signature, body_mismatch,
      unknown_key, schema or clock_range.

shirudo.keepalive
-----------------

.. clickhouse-table:: shirudo.keepalive
   :kind: store
   :queried-by: audit and ad-hoc queries only
   :ttl: The default of ``keepalive_retention_seconds`` in :table:`settings`;
      :src:`tools/backend/sql/apply-retention.sh` rewrites it from the setting
   :row-size: About 200 B per record compressed (README).
   :scale: Nodes times 1440 records per day times the retention. A
      retention of 30 days holds 432 million rows, about 86 GB.
   :reference: 600,000 rows, about 120 MB, at the default of 1 hour
   :bytes: 1.2e+08

   Every accepted record with its quote and body, kept for audit. No check
   reads this table.

   - A record sent twice has the same key and collapses into one row on
     merge.
   - quote and body are ZSTD-compressed.

   :received: When the backend received the record. Freshness (check 2) and
      retention count from it.
   :time: The OTLP Timestamp the target put on the log record. Not trusted for
      ordering.
   :host_name: host.name resource attribute: what the node claims to be called. Not
      an identity.
   :quote: The signed quote, ZSTD(1).
   :body: The signed body, ZSTD(1).
   :ak_name: Name of the TPM attestation key, or the ID of the node key that
      signed the record. This is the node's identity everywhere in the
      schema.
   :reset_count: TPM reset counter from the quote, or the boot count of a node
      key. First half of the ordering.
   :signed_by: tpm for a record an attestation key quoted, node_key for one a
      node key signed, which no TPM vouches for.
   :tenant: The tenant the record is filed under: the one its key enrolled into,
      empty for a key that has not enrolled.
   :clock: TPM clock from the quote, or the number of the keepalive in its
      boot. Second half of the ordering.
   :schema: Body schema. Must be shirudo.keepalive/1 or 1.x, else the record is
      rejected as schema.
   :boot_id: Identifies the boot that sent the record. Tamper baselines in
      boot_first are per boot.
   :version_id: Build identifier of the shirudo binary: SHA-256 over its git commit
      (with -dirty), config.mk and Makefile.shirudo. Printed by shirudo
      version --version-id. Check 3 requires it to be in expected_builds.
   :config_root: Digest of the node's configuration. One of the keys that groups peers
      for check 7.
   :kernel_release: Running kernel, for example ``7.4.2``. Groups peers
      (check 7) and is matched against kernel_vulns via kver().
   :image_id: OS image the node says it booted. Joins to sbom_images.
   :image_version: Version of that image.
   :image_root: Verity root of the image. When it matches the SBOM's
      root, the binding is verified.
   :verdict: The node's own overall verdict. Check 3 requires ok.
   :cond: Condition pairs, two bits each. Check 3 requires the low eight pairs
      to read 0x5555 (all OK).
   :flags: Bits 0 to 3 are faults and fail check 3 (bit 2: outcomes file
      damaged, bit 3: tamper counters unreadable). Bit 4: sync in progress.
      Bit 5: snapshot unsettled.
   :tamper: Tamper counters. Their sum must not rise within a boot (check 3).
      Empty when unreadable.
   :tree_id: The upatch tree the node follows. NULL means no tree, and
      checks 4 to 7 are skipped.
   :generation: Publication generation of the tree the node has seen.
   :base_seq: The record's window starts after this operation seq (exclusive).
   :last_seq: Last operation the node has applied (inclusive end of the window).
   :base_root: Hash-chain root at base_seq, 64 hex digits.
   :join_seq: The seq the node joined its tree at through a snapshot, NULL for a node
      that walked the tree from seq 0. Check 7 compares base_root only among nodes of
      the same join_seq.
   :projection_root: Hash-chain root after last_seq. Check 4 refolds the tree to reproduce
      it.
   :mask: Base64, two bits per operation in the window: 1 applied, 2 selector
      did not match, 3 attach module not loaded, 0 not reached. Decoded by
      mask_code().
   :set_sha256: Hash of the upatch set the node has loaded. Check 6 recomputes it.
   :count: Number of upatches loaded. Shown as loaded in node_status.
   :not_ok: Reported by the node and stored. No check reads it.

shirudo.rejected
----------------

.. clickhouse-table:: shirudo.rejected
   :kind: store
   :row-size: About 1 KB (estimate: raw quote and body, sorted by time so
      little cross-row compression).
   :scale: Refused records per day times 7 days. Near zero normally; one
      bad node at 1 per minute adds about 10,000 rows a week.
   :reference: About 10 MB per misbehaving node
   :bytes: 1e+07

   Every refused record and why. Check 1 counts the rejections of the
   last hour that carry a node's key. See :ref:`Backend ingest in
   Troubleshoot by symptom <troubleshoot-backend-ingest>` for what each
   reason means and what to do.

   :received: When it arrived.
   :reason: malformed: quote or signature missing or unparseable.
      bad_signature: does not verify or wrong signer. body_mismatch: quote
      is over a different body. unknown_key: signed by a node key
      node_keys does not hold. schema: unknown major version. clock_range:
      counters too large for order_key.
   :host_name: Claimed host name.
   :ak_name: Key name, for schema and clock_range. Empty for the
      reasons of the checker, which emits the key only for a quote or a
      signature it accepts.
   :tenant: The tenant the key enrolled into, empty when it has none.
   :reset_count: From the quote or the signature, for schema and clock_range,
      else 0.
   :clock: From the quote or the signature, for schema and clock_range, else 0.
   :quote: As sent, ZSTD(1).
   :body: As sent, ZSTD(1).

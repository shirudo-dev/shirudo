..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Set up
======

You need a ClickHouse server, the OpenTelemetry Collector Contrib
distribution (``otelcol-contrib``), and shirudo's operator package on the
ClickHouse host. The package installs the backend files under
``/usr/share/shirudo/backend``; run the schema commands from there.

1. Install the quote checker as the ``tpm_quote_check`` function. Copy
   the declaration beside the server's ``config.xml`` and the program
   into the server's ``user_scripts`` directory, then have the server
   read it:

   .. code-block:: console

      # install -m 0644 /usr/share/shirudo/backend/clickhouse/tpm_quote_check_function.xml /etc/clickhouse-server/config.d/
      # install -m 0755 "$(command -v shirudo-quote-check)" /var/lib/clickhouse/user_scripts/
      $ clickhouse-client --query 'SYSTEM RELOAD FUNCTIONS'

   The server starts up to four checker processes and keeps them. Each
   reads rows of ``attest``, ``sig``, ``ak`` and the body's SHA-256
   separated by tabs, and answers every row with one line of JSON. The
   checker keeps no state and no list of keys: a pass says that the body
   is what this key signed, not that the key lives in a genuine TPM.

2. Load the schema. The function has to exist first, because
   ``shirudo.checked_mv`` names it:

   .. code-block:: console

      $ cd /usr/share/shirudo/backend
      $ for file in sql/*.sql; do clickhouse-client <"$file"; done
      $ sql/apply-retention.sh

   Loading it again changes nothing. The user that loads it needs
   access management, as ``default`` has, because
   :src:`tools/backend/sql/60-access.sql` creates a role and row
   policies. ``sql/apply-retention.sh`` gives
   ``shirudo.keepalive`` and ``shirudo.boot_first`` the retention that
   ``shirudo.settings`` names (:doc:`maintain`). It runs
   ``clickhouse-client``, or the command given as its arguments:

   .. code-block:: console

      $ sql/apply-retention.sh clickhouse-client --host ch.example.com --secure

   Ingest takes a keepalive only with the token of the tenant its key
   enrolled into: load the tokens' digests with :doc:`tenants-put` and
   the enrollments with :doc:`enroll-put` or the enrollment service. A
   test backend whose targets carry made-up tokens sets ``tenant_check``
   to ``loose`` instead (:doc:`maintain`).

   A service that reads the backend for one tenant at a time reads as a
   user with the role ``shirudo_tenant_reader``:

   .. code-block:: console

      $ clickhouse-client --query "CREATE USER tenant_reader IDENTIFIED BY '<password>'"
      $ clickhouse-client --query 'GRANT shirudo_tenant_reader TO tenant_reader'

   The role may read the tables and views the queries of
   :src:`tools/xtop/sql/` read, and its row policies give it only the
   rows of the tenant each query names in the setting ``SQL_tenant``,
   whatever the query's ``WHERE`` says. A query without ``SQL_tenant``
   fails with ``UNKNOWN_SETTING``, and the rows of no tenant are read by
   no one with the role. The service sets ``SQL_tenant`` to its caller's
   tenant on every query; the policies cannot check that it set the
   right one. Every user without the role, the jobs, the collector and
   the services that write, reads every tenant's rows.

3. Run the collector with ``otelcol.yaml``. It reads its TLS certificate
   and key from ``/certs/server.pem`` and ``/certs/server.key`` and
   writes to ``tcp://clickhouse:9000`` as ``default``, unless
   ``OTLP_TLS_CERT``, ``OTLP_TLS_KEY``, ``CLICKHOUSE_ENDPOINT``,
   ``CLICKHOUSE_USER`` and ``CLICKHOUSE_PASSWORD`` say otherwise. The
   collector's user needs ``INSERT`` on ``otel.otel_logs`` and on
   ``otel.otel_metrics_gauge``, ``otel.otel_metrics_sum``,
   ``otel.otel_metrics_histogram``,
   ``otel.otel_metrics_exponential_histogram`` and
   ``otel.otel_metrics_summary``. It needs no schema privileges.
   Targets require TLS 1.3 with a hybrid ML-KEM key exchange, which a
   collector built with Go 1.24 or later offers. The collector hands
   each request's ``Authorization`` header, the target's tenant token,
   to ClickHouse as the log attribute ``shirudo.tenant_token``, which no
   table keeps, so put no authenticator in front of it that consumes
   that header.

4. Point the targets at the collector, as :doc:`/operate/run/telemetry`
   describes.

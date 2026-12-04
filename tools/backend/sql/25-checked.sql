-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The view that takes a keepalive from otel.otel_logs into
-- shirudo.checked (10-ingest.sql). It reads shirudo.settings,
-- shirudo.enrollments and shirudo.tenant_tokens, so it comes after
-- 20-reference.sql.

-- tpm_quote_check answers with one JSON line per record, which the
-- query takes apart. The innermost subquery keeps it at one call per
-- record.
--
-- A record's tenant is the tenant its key enrolled into, never the one
-- its token names. With tenant_check strict, a record is refused when
-- its token is missing or unknown (tenant_token), its key has not
-- enrolled (not_enrolled) or the two tenants differ (tenant). With
-- loose, none of these refuses it, and a key that has not enrolled is
-- filed under the tenant its token names, or none.
CREATE MATERIALIZED VIEW IF NOT EXISTS shirudo.checked_mv TO shirudo.checked AS
WITH (SELECT tenant_check FROM shirudo.settings FINAL) AS mode
SELECT
    c.time AS time,
    c.host_name AS host_name,
    c.quote AS quote,
    c.body AS body,
    c.ok AS ok,
    c.reason AS reason,
    c.ak_name AS ak_name,
    c.ak_public AS ak_public,
    c.reset_count AS reset_count,
    c.clock AS clock,
    if(e.tenant != '' OR mode = 'strict', e.tenant, k.tenant) AS tenant,
    multiIf(mode = 'loose' OR NOT c.ok, '',
            k.tenant = '', 'tenant_token',
            e.tenant = '', 'not_enrolled',
            k.tenant != e.tenant, 'tenant',
            '') AS tenant_reject
FROM
(
    SELECT
        time,
        host_name,
        quote,
        body,
        JSONExtractUInt(answer, 'ok') = 1 AS ok,
        JSONExtractString(answer, 'reason') AS reason,
        JSONExtractString(answer, 'ak_name') AS ak_name,
        JSONExtractString(answer, 'ak_public') AS ak_public,
        JSONExtractUInt(answer, 'reset_count') AS reset_count,
        JSONExtractUInt(answer, 'clock') AS clock,
        token_sha256
    FROM
    (
        SELECT
            Timestamp AS time,
            ResourceAttributes['host.name'] AS host_name,
            LogAttributes['shirudo.quote'] AS quote,
            Body AS body,
            extractGroups(quote, '^attest=([A-Za-z0-9+/=]+);sig=([A-Za-z0-9+/=]+);ak=([A-Za-z0-9+/=]+)$') AS field,
            tpm_quote_check(field[1], field[2], field[3], lower(hex(SHA256(body)))) AS answer,
            replaceRegexpOne(LogAttributes['shirudo.tenant_token'], '^[Bb][Ee][Aa][Rr][Ee][Rr] +', '') AS token,
            if(token = '', '', lower(hex(SHA256(token)))) AS token_sha256
        FROM otel.otel_logs
        WHERE EventName = 'shirudo.keepalive'
    )
) AS c
LEFT JOIN
(
    SELECT ak_name, tenant FROM shirudo.enrollments FINAL
) AS e ON e.ak_name = c.ak_name
LEFT JOIN
(
    SELECT token_sha256, tenant FROM shirudo.tenant_tokens FINAL WHERE removed = 0
) AS k ON k.token_sha256 = c.token_sha256;

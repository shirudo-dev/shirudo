-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The views that take a keepalive from otel.otel_logs into
-- shirudo.checked (10-ingest.sql), one for a record a TPM quoted and one
-- for a record a node key signed. They read shirudo.enrollments and
-- shirudo.node_keys, so they come after 20-reference.sql.

-- tpm_quote_check answers with one JSON line per record, which the
-- query takes apart. The innermost subquery keeps it at one call per
-- record.
--
-- A record's tenant is the tenant its key enrolled into, and none for a
-- key that has not enrolled.
--
-- A record without a quote that carries a shirudo.signature is
-- checked_signed_mv's. One with neither is checked here, and is
-- malformed.
CREATE MATERIALIZED VIEW IF NOT EXISTS shirudo.checked_mv TO shirudo.checked AS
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
    e.tenant AS tenant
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
        JSONExtractUInt(answer, 'clock') AS clock
    FROM
    (
        SELECT
            Timestamp AS time,
            ResourceAttributes['host.name'] AS host_name,
            LogAttributes['shirudo.quote'] AS quote,
            Body AS body,
            extractGroups(quote, '^attest=([A-Za-z0-9+/=]+);sig=([A-Za-z0-9+/=]+);ak=([A-Za-z0-9+/=]+)$') AS field,
            tpm_quote_check(field[1], field[2], field[3], lower(hex(SHA256(body)))) AS answer
        FROM otel.otel_logs
        WHERE EventName = 'shirudo.keepalive'
          AND NOT (LogAttributes['shirudo.quote'] = '' AND LogAttributes['shirudo.signature'] != '')
    )
) AS c
LEFT JOIN
(
    SELECT ak_name, tenant FROM shirudo.enrollments FINAL
) AS e ON e.ak_name = c.ak_name;

-- A keepalive a node key signed, which a target with tpm.mode = none
-- sends. The signature names the ID of its key. node_signature_check
-- gets the key shirudo.node_keys holds under that ID, empty when it
-- holds none, and answers with the ID of the key it was given, so a
-- record is filed under the key that signed it and under that key's
-- tenant, never under what the record says of itself. An answer for
-- another ID than the one the row was found under means the table is
-- wrong about the key, and the record is refused as unknown_key.
--
-- Such a record is the word of whoever holds the node key. It stands in
-- the columns of a quote, as 10-ingest.sql says, with an ak_name no
-- attestation key has, so that no enrollment and no record a TPM quoted
-- is ever taken for it.
CREATE MATERIALIZED VIEW IF NOT EXISTS shirudo.checked_signed_mv TO shirudo.checked AS
SELECT
    time,
    host_name,
    quote,
    body,
    answered AND signer_key = named_key AS ok,
    multiIf(ok, '', answered, 'unknown_key', JSONExtractString(answer, 'reason')) AS reason,
    if(ok, signer_key, '') AS ak_name,
    if(ok, public_key, '') AS ak_public,
    if(ok, JSONExtractUInt(answer, 'boot'), 0) AS reset_count,
    if(ok, JSONExtractUInt(answer, 'seq'), 0) AS clock,
    'node_key' AS signed_by,
    if(ok, key_tenant, '') AS tenant
FROM
(
    SELECT
        s.time AS time,
        s.host_name AS host_name,
        s.quote AS quote,
        s.body AS body,
        s.field[1] AS named_key,
        k.public_key AS public_key,
        k.tenant AS key_tenant,
        node_signature_check(k.public_key, s.field[2], s.field[3], s.field[4], lower(hex(SHA256(s.body)))) AS answer,
        JSONExtractUInt(answer, 'ok') = 1 AS answered,
        JSONExtractString(answer, 'node_key') AS signer_key
    FROM
    (
        SELECT
            Timestamp AS time,
            ResourceAttributes['host.name'] AS host_name,
            LogAttributes['shirudo.signature'] AS quote,
            Body AS body,
            extractGroups(quote, '^key=([0-9a-f]{64});boot=([0-9]+);seq=([0-9]+);sig=([A-Za-z0-9+/=]+)$') AS field
        FROM otel.otel_logs
        WHERE EventName = 'shirudo.keepalive'
          AND LogAttributes['shirudo.quote'] = '' AND LogAttributes['shirudo.signature'] != ''
    ) AS s
    LEFT JOIN
    (
        SELECT node_key, public_key, tenant FROM shirudo.node_keys FINAL
    ) AS k ON k.node_key = s.field[1]
);

-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- A keepalive with a shirudo.signature goes through
-- node_signature_check with the key shirudo.node_keys holds under the
-- ID it names, and on to keepalive under that ID and the key's tenant,
-- or to rejected. Its boot count and its number order it among the
-- records of its key, and the node has its key's tenant. A record with
-- a quote is checked as a quote, whatever else it carries, and a node
-- key and an attestation key never share a name. The signatures are in
-- the form test/stub-quote-check.sh reads, hence the name: test/run.sh
-- skips a test named *-stub when it installs a real checker.

CREATE TEMPORARY TABLE sent (host String, key String, boot UInt64, seq UInt64, signed_body UInt8, attribute String);

INSERT INTO sent VALUES
('first', 'K1', 2147483649, 1, 1, ''),
('second', 'K1', 2147483649, 2, 1, ''),
('next-boot', 'K1', 2147483650, 1, 1, ''),
('late', 'K1', 2147483649, 3, 1, ''),
('globex', 'G1', 2147483649, 1, 1, ''),
('altered', 'K1', 2147483649, 4, 0, ''),
('unknown', 'N1', 2147483649, 1, 1, ''),
('wrong-row', 'W0', 2147483649, 1, 1, ''),
('withdrawn', 'X1', 2147483649, 1, 1, ''),
('boot-of-a-tpm', 'K1', 7, 1, 1, ''),
('boots-beyond', 'K1', 2164260864, 1, 1, ''),
('number-beyond', 'K1', 2147483649, 1099511627776, 1, ''),
('reordered', 'K1', 0, 0, 1, 'boot=2147483649;key=@;seq=9;sig=@'),
('uppercase', 'K1', 0, 0, 1, 'key=^;boot=2147483649;seq=9;sig=@'),
('spaced', 'K1', 0, 0, 1, 'key=@; boot=2147483649;seq=9;sig=@');

INSERT INTO otel.otel_logs (Timestamp, ServiceName, Body, ResourceAttributes, ScopeName, LogAttributes, EventName)
WITH
    '{"schema":"shirudo.keepalive/1","boot_id":"168d20a1-5011-4e1b-9924-d8b73c85aa4e","verdict":"ok","count":1}' AS signed,
    if(signed_body, signed, replaceOne(signed, '"count":1', '"count":2')) AS body,
    lower(hex(SHA256(key))) AS id,
    concat(toString(boot), '/', toString(seq), '/', lower(hex(SHA256(signed)))) AS sig
SELECT '2026-11-11 10:00:00', 'shirudo', body, map('host.name', host), 'shirudo.keepalive',
       map('shirudo.signature',
           if(attribute = '',
              concat('key=', id, ';boot=', toString(boot), ';seq=', toString(seq), ';sig=', sig),
              replaceOne(replaceOne(replaceOne(attribute, 'key=@', concat('key=', id)), 'key=^', concat('key=', upper(id))),
                         'sig=@', concat('sig=2147483649/9/', lower(hex(SHA256(signed))))))),
       'shirudo.keepalive'
FROM sent;

-- A record that carries both, and the quote of an attestation key whose
-- public area is the text of node key K1.
INSERT INTO otel.otel_logs (Timestamp, ServiceName, Body, ResourceAttributes, ScopeName, LogAttributes, EventName)
WITH
    '{"schema":"shirudo.keepalive/1","boot_id":"168d20a1-5011-4e1b-9924-d8b73c85aa4e","verdict":"ok","count":1}' AS body,
    lower(hex(SHA256(body))) AS digest
SELECT '2026-11-11 10:00:00', 'shirudo', body, map('host.name', record.1), 'shirudo.keepalive',
       mapFilter((k, v) -> v != '', map('shirudo.quote', record.2, 'shirudo.signature', record.3)), 'shirudo.keepalive'
FROM
(
    SELECT arrayJoin([
        ('both', concat('attest=7/1/', digest, ';sig=good;ak=QUtB'),
         concat('key=', lower(hex(SHA256('K1'))), ';boot=2147483649;seq=5;sig=2147483649/5/', digest)),
        ('quoted', concat('attest=7/2/', digest, ';sig=good;ak=K1'), '')
    ]) AS record
);

SELECT 'keepalive';
SELECT host_name, signed_by, tenant, length(ak_name), ak_name = lower(hex(SHA256('K1'))), reset_count, clock
FROM shirudo.keepalive FINAL ORDER BY signed_by, ak_name, reset_count, clock;

SELECT 'latest';
SELECT host_name, signed_by, tenant, reset_count, clock
FROM shirudo.keepalive_latest FINAL ORDER BY signed_by, tenant, host_name;

SELECT 'nodes';
SELECT length(ak_name), max(ak_public), argMinMerge(node_id) AS node_id, max(trust)
FROM shirudo.nodes GROUP BY ak_name ORDER BY node_id;

SELECT 'node_tenants';
SELECT node_id, tenant FROM shirudo.node_tenants ORDER BY node_id;

SELECT 'rejected';
SELECT host_name, reason, length(ak_name), tenant, reset_count, clock
FROM shirudo.rejected ORDER BY host_name;

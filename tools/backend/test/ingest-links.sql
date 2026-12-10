-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- A link table written to otel.otel_logs as the collector writes it is
-- kept in link_tables under the SHA-256 of its body, whatever hash the
-- record claims, and once however often it arrives. A keepalive carries
-- the hash and the two counts in columns, and node_links gives the rows
-- of the table a node's newest record names, under the tenant of that
-- record: none for a record that names no table, a table that did not
-- arrive or one of another schema.

-- The records below carry a fixed time, long past the retention of
-- shirudo.keepalive.
SYSTEM STOP TTL MERGES shirudo.keepalive;

INSERT INTO otel.otel_logs (Timestamp, SeverityText, SeverityNumber, ServiceName, Body, ResourceAttributes, ScopeName, LogAttributes, EventName)
WITH
    '{"schema":"shirudo.attach/1","links":[{"upatch":"fw","program":"xdp_fw","section":"xdp","ifindex":2,"device":"eth0","state":"attached","position":null,"reason":null},{"upatch":"fw","program":"xdp_fw","section":"xdp","ifindex":5,"device":"bond0","state":"refused","position":null,"reason":"another XDP program attached"},{"upatch":"shaper","program":"tcx_in","section":"tcx/ingress","ifindex":2,"device":"eth0","state":"attached","position":1,"reason":null},{"upatch":"shaper","program":"tcx_in","section":"tcx/ingress","ifindex":9,"device":null,"state":"away","position":null,"reason":null}]}' AS links,
    '{"schema":"shirudo.attach/1","links":[]}' AS none,
    '{"schema":"shirudo.attach/2","links":[{"upatch":"fw","program":"xdp_fw"}]}' AS later
SELECT '2026-11-11 10:00:00', 'INFO', 9, 'shirudo', record.3,
       map('service.name', 'shirudo', 'host.name', record.1), 'shirudo.upatch.attach',
       map('shirudo.attach.sha256', record.4), record.2
FROM
(
    SELECT arrayJoin([
        ('edge-01', 'shirudo.upatch.attach.table', links, lower(hex(SHA256(links)))),
        ('edge-02', 'shirudo.upatch.attach.table', links, lower(hex(SHA256(links)))),
        ('core-01', 'shirudo.upatch.attach.table', none, lower(hex(SHA256(links)))),
        ('core-02', 'shirudo.upatch.attach.table', later, lower(hex(SHA256(later)))),
        ('edge-01', 'shirudo.upatch.attach.export', '{"kvlistValue":{"values":[]}}', '')
    ]) AS record
);

SELECT 'link_tables';
SELECT sha256, sha256 = lower(hex(SHA256(body))), length(body), JSONExtractString(body, 'schema')
FROM shirudo.link_tables FINAL ORDER BY length(body);

-- edge-01 and edge-02 name the same table, core-01 the table without
-- links, core-02 the table of another schema, late-01 a table that did
-- not arrive and old-01 none, as a body without the keys does. edge-01
-- and edge-02 are nodes of two tenants.
INSERT INTO shirudo.checked (received, host_name, body, ok, ak_name, ak_public, reset_count, clock, tenant)
SELECT '2026-11-11 10:00:00', node.1,
       concat('{"schema":"shirudo.keepalive/1","boot_id":"168d20a1-5011-4e1b-9924-d8b73c85aa4e","verdict":"ok","count":2', node.3, '}'),
       1, node.2, 'QUtB', 7, 60000, multiIf(node.1 = 'edge-01', 'acme', node.1 = 'edge-02', 'globex', '')
FROM
(
    SELECT arrayJoin([
        ('edge-01', '000b01', concat(',"attach_sha256":"', (SELECT sha256 FROM shirudo.link_tables FINAL WHERE length(body) > 200), '","attach_count":3,"attach_missing":1')),
        ('edge-02', '000b02', concat(',"attach_sha256":"', (SELECT sha256 FROM shirudo.link_tables FINAL WHERE length(body) > 200), '","attach_count":3,"attach_missing":1')),
        ('core-01', '000b03', ',"attach_sha256":"9d051b6801b71342e07832f1a02d66e44d4ddedf2b77518a5960e64f03aeec9d","attach_count":0,"attach_missing":0'),
        ('core-02', '000b04', concat(',"attach_sha256":"', (SELECT sha256 FROM shirudo.link_tables FINAL WHERE body LIKE '%attach/2%'), '","attach_count":1,"attach_missing":0')),
        ('late-01', '000b05', ',"attach_sha256":"00000000000000000000000000000000000000000000000000000000000000aa","attach_count":7,"attach_missing":2'),
        ('none-01', '000b06', ',"attach_sha256":null,"attach_count":0,"attach_missing":0'),
        ('old-01', '000b07', '')
    ]) AS node
);

SELECT 'keepalive';
SELECT host_name, attach_sha256, attach_count, attach_missing FROM shirudo.keepalive FINAL ORDER BY ak_name;

SELECT 'keepalive_latest';
SELECT host_name, attach_sha256, attach_count, attach_missing FROM shirudo.keepalive_latest FINAL ORDER BY ak_name;

SELECT 'node_links';
SELECT * EXCEPT (ak_name) FROM shirudo.node_links ORDER BY ak_name, upatch, ifindex;

SELECT 'nodes whose table is not here';
SELECT l.node_id
FROM shirudo.latest AS l
LEFT ANTI JOIN shirudo.link_tables AS t FINAL ON t.sha256 = l.attach_sha256
WHERE l.attach_sha256 IS NOT NULL
ORDER BY l.node_id;

-- A newer record of edge-02 names the table without links.
INSERT INTO shirudo.checked (received, host_name, body, ok, ak_name, ak_public, reset_count, clock, tenant) VALUES
('2026-11-11 10:01:00', 'edge-02', '{"schema":"shirudo.keepalive/1","boot_id":"168d20a1-5011-4e1b-9924-d8b73c85aa4e","verdict":"ok","count":0,"attach_sha256":"9d051b6801b71342e07832f1a02d66e44d4ddedf2b77518a5960e64f03aeec9d","attach_count":0,"attach_missing":0}', 1, '000b02', 'QUtB', 7, 120000, 'globex');

SELECT 'a node has the links of its newest record';
SELECT node_id, count() FROM shirudo.node_links GROUP BY node_id ORDER BY node_id;

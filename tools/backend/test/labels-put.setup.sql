-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- Four keys the backend knows in tenant acme, named edge-01, edge-02,
-- core-01 and lab-01. The newest records of the two edge nodes and
-- lab-01 name one config image, that of core-01 another. A fifth key,
-- enrolled into globex, is named edge-01 too and names the first image;
-- its newest record was filed under no tenant, and its enrollment wins.

INSERT INTO shirudo.nodes (ak_name, node_id)
SELECT record.1, argMinState(record.2, toDateTime64(0, 3))
FROM (SELECT arrayJoin([('000b01', 'edge-01'), ('000b02', 'edge-02'), ('000b03', 'core-01'),
                        ('000b04', 'lab-01'), ('000b05', 'edge-01')]) AS record)
GROUP BY record.1;

INSERT INTO shirudo.keepalive_latest (ak_name, tenant, order_key, config_root) VALUES
('000b01', 'acme', 1, repeat('c1', 32)),
('000b02', 'acme', 1, repeat('c1', 32)),
('000b03', 'acme', 1, repeat('c2', 32)),
('000b04', 'acme', 1, repeat('c1', 32)),
('000b05', '', 1, repeat('c1', 32));

INSERT INTO shirudo.enrollments (ak_name, ek_name, node_id, source, tenant) VALUES
('000b05', '', 'edge-01', 'test', 'globex');

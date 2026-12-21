-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- shirudo.boot_first drops a boot's row boot_first_retention_seconds,
-- thirty days by default, after the boot was last used, and a boot that
-- is its node's current one is used at every refresh of
-- shirudo.boot_first_keep_mv. So the baseline of a boot that has run for
-- forty days is still its first record's, and a rise since then fails
-- check 3; the same holds for a node that was silent all that time. The
-- row of a boot the node has left is gone. Should a baseline be lost all
-- the same, check 3 compares with zero, where the counters start: a
-- total above zero fails rather than passing as the new baseline.
--
-- Rows forty days old are past their TTL when this test inserts them,
-- which a refresh would have prevented in time, so TTL merges are
-- stopped until the refresh has run.

SYSTEM STOP TTL MERGES shirudo.boot_first;

-- The publication of testing/fixtures/keepalive/tree-1.1.0.json, as the
-- ingest job loads it: generation 3 with its three operations.
INSERT INTO shirudo.tree_pubs (tree_id, generation, manifest_digest, parent_manifest_digest, head_seq, published_at) VALUES
('fleet-base', 3, '1f327364233e3f2dcebcd13c0af8d84f886201531b135294bd7356a2f7ed680b', '4ee49208ad87695d862c8cc976d1c910170a3de611cfcee2ce181efd8e0a2942', 3, now64(3) - INTERVAL 10 MINUTE);
INSERT INTO shirudo.tree_ops (tree_id, seq, op, id, selector, repository, manifest_digest, layer_digest, payload_sha256, operation_digest) VALUES
('fleet-base', 1, 'add', 'xfs-fix', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-base', '98f2c22f02ed3106f44cefae608868f529a38fada82d52a263f230cbda076144', '9ecc7c28f423abab4de35c3dbcb2af66dd44df59c0dcd52f465f7bc6338772e6', '59f8ad56dfc63ce2b91d4b2edd89218694bee7287eaafe06a8624869210cf885', '5841b2ec2276047733dee56bcb0d8794537e72097691ab7be51d4cfe5a55c574'),
('fleet-base', 2, 'delete', 'xfs-fix', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-base', '4d4f3bf9f68bf0dcbd06bffe4aa9eaf83444430e60936b9b2d11ec6229130a1b', 'e80b73d1bf9f8b4d50e5037f317e68bc4c8b15532187b1a3d73b5152a1596c55', 'f6a8fbb53b29691f47d8e9059a3796ecce2a48e693ec444da690209edef000f1', '4aa4b0976163f7756c45caa47882c61ac772fd4a62855a38aaa0a8e6af689be0'),
('fleet-base', 3, 'add', 'xfs-fix', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-base', 'b25c835b353ba101d51c4473d602764c2f8746a6e60342bcf49d510a868cb62a', '653919e8cd88d08fc0d7d3bee8ac27323fadac7ec0a8b8eb6e9dc5a68c36bc97', '82db4a710ddb53f6e3e245e01001242cfb2d628e542e9ffefbb343b01c48a7bf', '2c6a7bd4cd6c21a0eee4a2ce727f982001d294cda5ed5c6366180d7fd7bc7a78');
INSERT INTO shirudo.expected_builds (version_id, note) VALUES
('d6d918ad22ff597579e6678bef75adca84d30f9661e0b7bbdbf534eebc138c1f', 'shirudo 2026.11');

-- The bodies of testing/fixtures/keepalive/, byte for byte.
CREATE TEMPORARY TABLE fixture (name String, body String);
INSERT INTO fixture VALUES
('node-a-1.1.0', '{"schema":"shirudo.keepalive/1","boot_id":"168d20a1-5011-4e1b-9924-d8b73c85aa4e","version_id":"d6d918ad22ff597579e6678bef75adca84d30f9661e0b7bbdbf534eebc138c1f","config_root":"1d8465c5b17838303fee92b3905420d294d2c22c576a0bdef0f69f190ed22807","kernel_release":"7.4.2","image_id":"fleet-os","image_version":"2026.11.1","image_root":"a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c","verdict":"ok","cond":21845,"flags":0,"tamper":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"integrity":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"tree_id":"fleet-base","generation":3,"base_seq":0,"last_seq":3,"base_root":"0000000000000000000000000000000000000000000000000000000000000000","projection_root":"b90f96d03ebc2149e51273ac354f32defc039d78402edead0745a9f54cc811ec","mask":"VA==","set_sha256":"74e5bd2c665109f6d8f926af5476c266ad70ab07293ff13b1a13d0b89aa5c1bf","count":1,"not_ok":0}');


CREATE TEMPORARY TABLE record (host String, boot String, reset_count UInt64, clock UInt64, age_days UInt32, tamper UInt64);

INSERT INTO record VALUES
('long-boot', '00000000-0000-4000-8000-00000000000a', 1, 1000, 40, 3),
('rebooted', '00000000-0000-4000-8000-00000000000b', 1, 1000, 40, 1),
('rebooted', '00000000-0000-4000-8000-00000000000c', 2, 1000, 35, 0),
('silent', '00000000-0000-4000-8000-00000000000d', 1, 1000, 40, 4);

INSERT INTO shirudo.checked (received, host_name, body, ok, ak_name, ak_public, reset_count, clock)
SELECT now64(3) - INTERVAL r.age_days DAY, r.host,
       replaceOne(replaceOne(f.body, '168d20a1-5011-4e1b-9924-d8b73c85aa4e', r.boot),
                  '"tamper":[0,', concat('"tamper":[', toString(r.tamper), ',')),
       1, concat('000b', r.host), 'QUtB', r.reset_count, r.clock
FROM record AS r, fixture AS f;

SYSTEM REFRESH VIEW shirudo.boot_first_keep_mv;
SYSTEM WAIT VIEW shirudo.boot_first_keep_mv;
SYSTEM START TTL MERGES shirudo.boot_first;
OPTIMIZE TABLE shirudo.boot_first FINAL;

SELECT 'boot_first after forty days';
SELECT substring(ak_name, 5), boot_id, argMinMerge(tamper_first), max(last_used) > now() - INTERVAL 1 HOUR
FROM shirudo.boot_first GROUP BY ak_name, boot_id ORDER BY ak_name, boot_id;

-- Today's records: one counter of the long boot is up by two, the silent
-- node is back with the total it had, and two nodes start a boot with a
-- total of two and of zero.
TRUNCATE TABLE record;
INSERT INTO record VALUES
('long-boot', '00000000-0000-4000-8000-00000000000a', 1, 2000, 0, 5),
('rebooted', '00000000-0000-4000-8000-00000000000c', 2, 2000, 0, 0),
('silent', '00000000-0000-4000-8000-00000000000d', 1, 2000, 0, 4),
('lost-baseline', '00000000-0000-4000-8000-00000000000e', 1, 2000, 0, 2),
('lost-baseline-at-zero', '00000000-0000-4000-8000-00000000000f', 1, 2000, 0, 0);

INSERT INTO shirudo.checked (received, host_name, body, ok, ak_name, ak_public, reset_count, clock)
SELECT now64(3) - INTERVAL r.age_days DAY, r.host,
       replaceOne(replaceOne(f.body, '168d20a1-5011-4e1b-9924-d8b73c85aa4e', r.boot),
                  '"tamper":[0,', concat('"tamper":[', toString(r.tamper), ',')),
       1, concat('000b', r.host), 'QUtB', r.reset_count, r.clock
FROM record AS r, fixture AS f;

-- What an expired baseline leaves: no row for the boot.
DELETE FROM shirudo.boot_first WHERE ak_name LIKE '000blost-baseline%';

SYSTEM REFRESH VIEW shirudo.node_status_mv;
SYSTEM WAIT VIEW shirudo.node_status_mv;

SELECT 'check 3 today';
SELECT node_id, status, failed_check, log[3] FROM shirudo.node_status ORDER BY node_id;

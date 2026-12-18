-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- Nodes that joined the tree of test/history-base.sql through the
-- snapshot at seq 6, which holds the operations 3, 5 and 6: an edge
-- node applied 3 and 6 and passed over 5, then processed 7 and 8. Its
-- window holds the operations of the snapshot before the ones past the
-- join, and its base_seq is below its join_seq while it does.
-- snap-whole is first heard from with a window that holds them all:
-- checks 4 and 6 hold it against the tree alone, and its history has a
-- row for each operation of the snapshot and none for seq 1, 2 and 4.
-- snap-held was heard from at the join; its next window starts after
-- operation 3, and its base is verified against the row stored there.
-- snap-slid sends that record first: a gap at seq 3. snap-liar sends it
-- with another base_root than its history holds, and snap-flip a window
-- from seq 0 that has operation 5 applied where its history has it
-- passed over. The window of snap-past starts after operation 6, the
-- last of the snapshot, and is read like the window of a node that took
-- every operation of the tree. snap-unknown joined through the snapshot
-- at seq 4, which generation 3 names and tree_snapshots does not hold,
-- as when the registry no longer held it for the ingest job. snap-forged
-- names seq 5 as its join, where no publication names a snapshot, and
-- the base of snap-stray is no operation of its snapshot. edge-walk
-- took the tree from seq 1 and is at the same base_seq and last_seq as
-- snap-whole, with another window: the two are no peers.

-- Generation 2 ends the first segment at seq 4. The segments after it
-- start at seq 4 and 6 and name the snapshots there.
INSERT INTO shirudo.tree_pubs (tree_id, generation, manifest_digest, parent_manifest_digest, head_seq, segment_base_seq, segment_manifest_digest, snapshot_manifest_digest, published_at) VALUES
('fleet-long', 1, '1111111111111111111111111111111111111111111111111111111111111111', '', 2, 0, '', '', now64(3) - INTERVAL 40 MINUTE),
('fleet-long', 2, '2222222222222222222222222222222222222222222222222222222222222222', '1111111111111111111111111111111111111111111111111111111111111111', 4, 0, '', '', now64(3) - INTERVAL 30 MINUTE),
('fleet-long', 3, '3333333333333333333333333333333333333333333333333333333333333333', '2222222222222222222222222222222222222222222222222222222222222222', 6, 4, '2222222222222222222222222222222222222222222222222222222222222222', '4444444444444444444444444444444444444444444444444444444444444400', now64(3) - INTERVAL 20 MINUTE),
('fleet-long', 4, '4444444444444444444444444444444444444444444444444444444444444444', '3333333333333333333333333333333333333333333333333333333333333333', 8, 6, '3333333333333333333333333333333333333333333333333333333333333333', '6666666666666666666666666666666666666666666666666666666666666600', now64(3) - INTERVAL 10 MINUTE);
-- Operations 1 to 3 are those of
-- testing/fixtures/keepalive/tree-1.1.0.json; the digests of the others
-- are made up.
INSERT INTO shirudo.tree_ops (tree_id, seq, op, id, selector, repository, manifest_digest, layer_digest, payload_sha256, operation_digest) VALUES
('fleet-long', 1, 'add', 'xfs-fix', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-long', '98f2c22f02ed3106f44cefae608868f529a38fada82d52a263f230cbda076144', '9ecc7c28f423abab4de35c3dbcb2af66dd44df59c0dcd52f465f7bc6338772e6', '59f8ad56dfc63ce2b91d4b2edd89218694bee7287eaafe06a8624869210cf885', '5841b2ec2276047733dee56bcb0d8794537e72097691ab7be51d4cfe5a55c574'),
('fleet-long', 2, 'delete', 'xfs-fix', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-long', '4d4f3bf9f68bf0dcbd06bffe4aa9eaf83444430e60936b9b2d11ec6229130a1b', 'e80b73d1bf9f8b4d50e5037f317e68bc4c8b15532187b1a3d73b5152a1596c55', 'f6a8fbb53b29691f47d8e9059a3796ecce2a48e693ec444da690209edef000f1', '4aa4b0976163f7756c45caa47882c61ac772fd4a62855a38aaa0a8e6af689be0'),
('fleet-long', 3, 'add', 'xfs-fix', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-long', 'b25c835b353ba101d51c4473d602764c2f8746a6e60342bcf49d510a868cb62a', '653919e8cd88d08fc0d7d3bee8ac27323fadac7ec0a8b8eb6e9dc5a68c36bc97', '82db4a710ddb53f6e3e245e01001242cfb2d628e542e9ffefbb343b01c48a7bf', '2c6a7bd4cd6c21a0eee4a2ce727f982001d294cda5ed5c6366180d7fd7bc7a78'),
('fleet-long', 4, 'add', 'net-guard', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-long', '4444444444444444444444444444444444444444444444444444444444444404', '4444444444444444444444444444444444444444444444444444444444444414', 'c1a4ce09e5b1fb14befa6c31b1686c93d65751a5f7882a70ba74ae53eff1c445', 'b5a7fd0926194d53c3c38d9a9f33191d22dbcf421eabb6a095af1b0dda854017'),
('fleet-long', 5, 'add', 'log-tap', '{"labels":{"role":["core"]}}', 'oci://registry.example.com/shirudo/fleet-long', '5555555555555555555555555555555555555555555555555555555555555505', '5555555555555555555555555555555555555555555555555555555555555515', '1c838773b1a663e05f30a70eb492a091cf7edf9e8636c0467bf4c75bc6492b60', '7e7d4e53558bdf3a32dad9b9cb76617d8c4d72df92da85bae8b80ea39dbc8de3'),
('fleet-long', 6, 'add', 'net-guard', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-long', '6666666666666666666666666666666666666666666666666666666666666606', '6666666666666666666666666666666666666666666666666666666666666616', '04327d1d09b5fd365976ae08b7868ce475c7e05ea06e7953298dc49f0b49a73e', '9482a7501c078b476df790ad7f3d293fc33c8fac98656b942fa9c04066fe6701'),
('fleet-long', 7, 'delete', 'log-tap', '{"labels":{"role":["core"]}}', 'oci://registry.example.com/shirudo/fleet-long', '7777777777777777777777777777777777777777777777777777777777777707', '7777777777777777777777777777777777777777777777777777777777777717', '8b0e09319c7612405a657c8adb8ddae1094224cfe816b63ee7713f982014736b', '48c8470b6db1077529650c52be2eada465d1ec6795565532a79aa0432e268152'),
('fleet-long', 8, 'delete', 'net-guard', '{"labels":{"role":["edge"]}}', 'oci://registry.example.com/shirudo/fleet-long', '8888888888888888888888888888888888888888888888888888888888888808', '8888888888888888888888888888888888888888888888888888888888888818', '45517a96247744dacfcb009e9b9a1393feb7593641b463b8bb60a8bec3a545b2', 'a7e69500fd7613e54bcbd7dccffe0d8a081145e93a59f2230114d08b9c8a81cd');
INSERT INTO shirudo.expected_builds (version_id, note) VALUES
('d6d918ad22ff597579e6678bef75adca84d30f9661e0b7bbdbf534eebc138c1f', 'shirudo 2026.11');

-- The body of node A of testing/fixtures/keepalive/ with the tree keys
-- left for each record to fill in.
CREATE TEMPORARY TABLE fixture (name String, body String);
INSERT INTO fixture VALUES
('a', '{"schema":"shirudo.keepalive/1","boot_id":"168d20a1-5011-4e1b-9924-d8b73c85aa4e","version_id":"d6d918ad22ff597579e6678bef75adca84d30f9661e0b7bbdbf534eebc138c1f","config_root":"1d8465c5b17838303fee92b3905420d294d2c22c576a0bdef0f69f190ed22807","kernel_release":"7.4.2","image_id":"fleet-os","image_version":"2026.11.1","image_root":"a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c","verdict":"ok","cond":21845,"flags":0,"tamper":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],@TREE@,"not_ok":0}');

-- The tree keys of each record of an edge node. xfs-fix, which shields
-- against EXAMPLE-0101, is last added at seq 3.
CREATE TEMPORARY TABLE tree_keys (path String, generation UInt64, base_seq UInt64, last_seq UInt64, join_seq UInt64, base_root String, projection_root String, mask String, set_sha256 String, count UInt64);
INSERT INTO tree_keys VALUES
('joined', 3, 0, 6, 6, '0000000000000000000000000000000000000000000000000000000000000000', '4901c8160a709d41433f97869178d8fb4d1f34bf54e09232c6dfef749c062ddf', 'ZA==', '39cfdd2bbb3ee01e93c5f663d4f5b416ed5eac60af43d1a88d075b4d352fd352', 2),
('whole', 4, 0, 8, 6, '0000000000000000000000000000000000000000000000000000000000000000', 'b861dd9e2d1d5526019519b7313111bb008f92b508483c8ccd413fb4a6593eba', 'ZkA=', '74e5bd2c665109f6d8f926af5476c266ad70ab07293ff13b1a13d0b89aa5c1bf', 1),
('slid', 4, 3, 8, 6, 'c603b833c206ef0094021bd7597302bb6c20793cde78030f641e9ccf3eba0689', 'b861dd9e2d1d5526019519b7313111bb008f92b508483c8ccd413fb4a6593eba', 'mQ==', '74e5bd2c665109f6d8f926af5476c266ad70ab07293ff13b1a13d0b89aa5c1bf', 1),
('past', 4, 6, 8, 6, '4901c8160a709d41433f97869178d8fb4d1f34bf54e09232c6dfef749c062ddf', 'b861dd9e2d1d5526019519b7313111bb008f92b508483c8ccd413fb4a6593eba', 'kA==', '74e5bd2c665109f6d8f926af5476c266ad70ab07293ff13b1a13d0b89aa5c1bf', 1),
-- The window of slid from the zero root: its fold ends at the
-- projection_root it names, and its base is not what the node said
-- before.
('liar', 4, 3, 8, 6, '0000000000000000000000000000000000000000000000000000000000000000', 'eb9fe0ef6613de4e52d48e70e06d21a59f6fb20d2d630cabfb9c4aa6ed0c165c', 'mQ==', '74e5bd2c665109f6d8f926af5476c266ad70ab07293ff13b1a13d0b89aa5c1bf', 1),
-- The window of whole with operation 5 applied, which the node passed
-- over at its join.
('flip', 4, 0, 8, 6, '0000000000000000000000000000000000000000000000000000000000000000', '9aed14af9b531e9de145a30515dd97525170df0aee158f986572cc389aac0edc', 'VkA=', '403261483b351e163aa3d2e0857f2fc1f0beeeaca93eeb5de99d0b36100f8e46', 2),
('unknown', 4, 0, 8, 4, '0000000000000000000000000000000000000000000000000000000000000000', 'b861dd9e2d1d5526019519b7313111bb008f92b508483c8ccd413fb4a6593eba', 'ZkA=', '74e5bd2c665109f6d8f926af5476c266ad70ab07293ff13b1a13d0b89aa5c1bf', 1),
('forged', 4, 0, 8, 5, '0000000000000000000000000000000000000000000000000000000000000000', 'b861dd9e2d1d5526019519b7313111bb008f92b508483c8ccd413fb4a6593eba', 'ZkA=', '74e5bd2c665109f6d8f926af5476c266ad70ab07293ff13b1a13d0b89aa5c1bf', 1),
('stray', 4, 4, 8, 6, 'c603b833c206ef0094021bd7597302bb6c20793cde78030f641e9ccf3eba0689', 'b861dd9e2d1d5526019519b7313111bb008f92b508483c8ccd413fb4a6593eba', 'mQ==', '74e5bd2c665109f6d8f926af5476c266ad70ab07293ff13b1a13d0b89aa5c1bf', 1),
('walked', 4, 0, 8, 0, '0000000000000000000000000000000000000000000000000000000000000000', '86b68d63db2d31ad5ff4d7712927e8acf20e15511dab225348fdb072ff3e1834', 'VZk=', '74e5bd2c665109f6d8f926af5476c266ad70ab07293ff13b1a13d0b89aa5c1bf', 1);

INSERT INTO shirudo.tree_snapshots (tree_id, seq, manifest_digest, ops) VALUES
('fleet-long', 6, '6666666666666666666666666666666666666666666666666666666666666600', [3, 5, 6]);
INSERT INTO shirudo.upatch_fixes (tree_id, seq, id, advisory, source) VALUES
('fleet-long', 1, 'xfs-fix', 'EXAMPLE-0101', 'fixes'),
('fleet-long', 3, 'xfs-fix', 'EXAMPLE-0101', 'fixes');
INSERT INTO shirudo.kernel_vulns (vuln_id, introduced, fixed, severity) VALUES
('EXAMPLE-0101', [7, 0], [7, 4, 5], 'HIGH');

-- A record of a node that took the tree from seq 1 has no join_seq.
CREATE TEMPORARY TABLE records (round UInt64, host String, body String);
INSERT INTO records
SELECT r.1, r.2,
       replaceOne(f.body, '@TREE@',
                  format('"tree_id":"fleet-long","generation":{},"base_seq":{},"last_seq":{},"base_root":"{}","projection_root":"{}","mask":"{}"{},"set_sha256":"{}","count":{}',
                         toString(t.generation), toString(t.base_seq), toString(t.last_seq),
                         t.base_root, t.projection_root, t.mask,
                         if(t.join_seq = 0, '', concat(',"join_seq":', toString(t.join_seq))),
                         t.set_sha256, toString(t.count)))
FROM (SELECT arrayJoin([
          (1, 'snap-held', 'joined'), (1, 'snap-past', 'joined'), (1, 'snap-liar', 'joined'),
          (1, 'snap-flip', 'joined'), (2, 'snap-flip', 'flip'),
          (2, 'snap-whole', 'whole'), (2, 'snap-held', 'slid'), (2, 'snap-slid', 'slid'),
          (2, 'snap-liar', 'liar'), (2, 'snap-past', 'past'), (2, 'snap-unknown', 'unknown'),
          (2, 'snap-forged', 'forged'), (2, 'snap-stray', 'stray'), (2, 'edge-walk', 'walked')]) AS r) AS x
INNER JOIN fixture AS f ON f.name = 'a'
INNER JOIN tree_keys AS t ON t.path = r.3;

INSERT INTO shirudo.checked (host_name, body, ok, ak_name, ak_public, reset_count, clock)
SELECT host, body, 1, concat('000b', host), 'QUtB', 1, 1000 * round FROM records WHERE round = 1;
SYSTEM REFRESH VIEW shirudo.node_status_mv;
SYSTEM WAIT VIEW shirudo.node_status_mv;
SELECT 'at the join';
SELECT node_id, status, failed_check, log[4], log[6], log[7] FROM shirudo.node_status ORDER BY node_id;
SYSTEM REFRESH VIEW shirudo.node_ops_mv;
SYSTEM WAIT VIEW shirudo.node_ops_mv;

INSERT INTO shirudo.checked (host_name, body, ok, ak_name, ak_public, reset_count, clock)
SELECT host, body, 1, concat('000b', host), 'QUtB', 1, 1000 * round FROM records WHERE round = 2;
SYSTEM REFRESH VIEW shirudo.node_status_mv;
SYSTEM WAIT VIEW shirudo.node_status_mv;
SELECT 'two operations later';
SELECT node_id, status, failed_check, log[4], log[5], log[6], log[7] FROM shirudo.node_status ORDER BY node_id;

SELECT 'contradictions';
SELECT n.node_id, c.reason, c.seq
FROM shirudo.history_conflicts AS c
INNER JOIN shirudo.node_status AS n ON n.ak_name = c.ak_name
ORDER BY n.node_id;

SYSTEM REFRESH VIEW shirudo.node_ops_mv;
SYSTEM WAIT VIEW shirudo.node_ops_mv;
SYSTEM REFRESH VIEW shirudo.node_status_mv;
SYSTEM WAIT VIEW shirudo.node_status_mv;
SYSTEM REFRESH VIEW shirudo.node_vulns_mv;
SYSTEM WAIT VIEW shirudo.node_vulns_mv;
SELECT 'with the history taken in';
SELECT node_id, status, failed_check, log[4], log[6] FROM shirudo.node_status ORDER BY node_id;

SELECT 'history';
SELECT n.node_id, h.seq, h.code, substring(lower(hex(h.root)), 1, 8)
FROM shirudo.node_ops AS h FINAL
INNER JOIN shirudo.node_status AS n ON n.ak_name = h.ak_name
ORDER BY n.node_id, h.seq;

SELECT 'shield';
SELECT node_id, vuln_id, exposure, upatch_id, applied_seq, applied_op
FROM shirudo.node_vulns ORDER BY node_id, vuln_id;

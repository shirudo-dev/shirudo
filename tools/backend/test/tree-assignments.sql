-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The assignments of trees to nodes. Two tenants each have a tree named
-- fleet-base, in a repository of their own. A newer put of a tree, a
-- group or a node replaces the row, a row put again with removed set
-- is gone, and a key has one row whichever tenant put it last.
-- shirudo.tree_assignments gives every node bound in the tenant it
-- enrolled into the tree of its group in that tenant, beside the tree its newest record reports: the one
-- assigned, another one, none, or no record at all. The change log
-- keeps every row, in the order of the changes.

INSERT INTO shirudo.trees (tenant, tree_id, endpoint, reference, put_by, put_at) VALUES
('acme', 'fleet-base', 'oci://registry.example.com/acme/fleet-base', 'v1', 'alice', '2026-11-01 10:00:00.000'),
('acme', 'fleet-canary', 'oci://registry.example.com/acme/fleet-canary', 'stable', 'alice', '2026-11-01 10:00:00.000'),
('acme', 'fleet-old', 'oci://registry.example.com/acme/fleet-old', 'stable', 'alice', '2026-11-01 10:00:00.000'),
('umbrella', 'fleet-base', 'oci://registry.example.com/umbrella/fleet-base',
 'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', 'bob', '2026-11-01 10:00:00.000');
-- The reference of acme's fleet-base moves, and fleet-old is deleted.
INSERT INTO shirudo.trees (tenant, tree_id, endpoint, reference, put_by, put_at) VALUES
('acme', 'fleet-base', 'oci://registry.example.com/acme/fleet-base', 'stable', 'carol', '2026-11-02 10:00:00.000');
INSERT INTO shirudo.trees (tenant, tree_id, endpoint, reference, removed, put_by, put_at) VALUES
('acme', 'fleet-old', 'oci://registry.example.com/acme/fleet-old', 'stable', 1, 'carol', '2026-11-02 10:00:00.000');

INSERT INTO shirudo.deploy_groups (tenant, name, tree_id, put_by, put_at) VALUES
('acme', 'prod', 'fleet-canary', 'alice', '2026-11-01 11:00:00.000'),
('acme', 'canary', 'fleet-canary', 'alice', '2026-11-01 11:00:00.000'),
('umbrella', 'prod', 'fleet-base', 'bob', '2026-11-01 11:00:00.000');
-- acme's prod moves to fleet-base.
INSERT INTO shirudo.deploy_groups (tenant, name, tree_id, put_by, put_at) VALUES
('acme', 'prod', 'fleet-base', 'carol', '2026-11-02 11:00:00.000');

INSERT INTO shirudo.node_groups (ak_name, tenant, deploy_group, put_by, put_at) VALUES
('000b01', 'acme', 'prod', 'alice', '2026-11-01 12:00:00.000'),
('000b02', 'acme', 'prod', 'alice', '2026-11-01 12:00:00.000'),
('000b03', 'acme', 'prod', 'alice', '2026-11-01 12:00:00.000'),
('000b04', 'acme', 'prod', 'alice', '2026-11-01 12:00:00.000'),
('000b05', 'acme', 'prod', 'alice', '2026-11-01 12:00:00.000'),
('000b06', 'umbrella', 'prod', 'bob', '2026-11-01 12:00:00.000'),
('000b07', 'acme', 'prod', 'alice', '2026-11-01 12:00:00.000'),
('000b08', 'acme', 'prod', 'alice', '2026-11-01 12:00:00.000');
-- 000b02 moves to canary, 000b05 is unbound, and 000b07, unbound in
-- acme, is bound in umbrella.
INSERT INTO shirudo.node_groups (ak_name, tenant, deploy_group, put_by, put_at) VALUES
('000b02', 'acme', 'canary', 'carol', '2026-11-02 12:00:00.000');
INSERT INTO shirudo.node_groups (ak_name, tenant, deploy_group, removed, put_by, put_at) VALUES
('000b05', 'acme', 'prod', 1, 'carol', '2026-11-02 12:00:00.000'),
('000b07', 'acme', 'prod', 1, 'carol', '2026-11-02 12:00:00.000');
INSERT INTO shirudo.node_groups (ak_name, tenant, deploy_group, put_by, put_at) VALUES
('000b07', 'umbrella', 'prod', 'bob', '2026-11-03 12:00:00.000');

-- 000b07 enrolled into umbrella and 000b08, which acme bound, too, so
-- 000b08 is assigned nothing.
INSERT INTO shirudo.enrollments (ak_name, ek_name, node_id, source, tenant) VALUES
('000b01', '', 'n01', 'test', 'acme'),
('000b02', '', 'n02', 'test', 'acme'),
('000b03', '', 'n03', 'test', 'acme'),
('000b04', '', 'n04', 'test', 'acme'),
('000b05', '', 'n05', 'test', 'acme'),
('000b06', '', 'n06', 'test', 'umbrella'),
('000b07', '', 'n07', 'test', 'umbrella'),
('000b08', '', 'n08', 'test', 'umbrella');

-- The newest record of 000b01 names its tree, that of 000b02 the tree
-- it had before, that of 000b03 none; 000b04 has sent nothing. 000b09
-- sends records and is bound nowhere.
INSERT INTO shirudo.keepalive_latest (ak_name, order_key, received, tree_id) VALUES
('000b01', 1, '2026-11-03 09:00:00.000', 'fleet-base'),
('000b02', 1, '2026-11-03 09:01:00.000', 'fleet-base'),
('000b03', 1, '2026-11-03 09:02:00.000', NULL),
('000b06', 1, '2026-11-03 09:03:00.000', 'fleet-base'),
('000b07', 1, '2026-11-03 09:04:00.000', 'fleet-base'),
('000b09', 1, '2026-11-03 09:05:00.000', 'fleet-base');

SELECT 'trees';
SELECT tenant, tree_id, endpoint, reference, put_by FROM shirudo.trees FINAL WHERE removed = 0 ORDER BY tenant, tree_id;
SELECT 'groups';
SELECT tenant, name, tree_id, put_by FROM shirudo.deploy_groups FINAL WHERE removed = 0 ORDER BY tenant, name;
SELECT 'nodes';
SELECT ak_name, tenant, deploy_group, removed, put_by FROM shirudo.node_groups FINAL ORDER BY ak_name;
SELECT 'assignments';
SELECT ak_name, tenant, deploy_group, tree_id, endpoint, reference, reported_tree_id, reported_at
FROM shirudo.tree_assignments ORDER BY ak_name;
SELECT toTypeName(reported_tree_id), toTypeName(reported_at) FROM shirudo.tree_assignments LIMIT 1;
SELECT 'not on the assigned tree';
SELECT ak_name, tree_id, reported_tree_id FROM shirudo.tree_assignments
WHERE reported_at IS NOT NULL AND ifNull(reported_tree_id, '') != tree_id ORDER BY ak_name;

INSERT INTO shirudo.tree_changes (at, tenant, operator, action, subject, value) VALUES
('2026-11-02 12:00:00.000', 'acme', 'carol', 'node.delete', '000b05', ''),
('2026-11-01 10:00:00.000', 'acme', 'alice', 'tree.put', 'fleet-base',
 '{"endpoint":"oci://registry.example.com/acme/fleet-base","reference":"v1"}'),
('2026-11-01 11:00:00.000', 'umbrella', 'bob', 'group.put', 'prod', '{"tree_id":"fleet-base"}'),
('2026-11-01 12:00:00.000', 'acme', 'alice', 'node.put', '000b05', '{"group":"prod"}');
SELECT 'changes';
SELECT at, tenant, operator, action, subject, JSONExtractString(value, 'reference'), JSONExtractString(value, 'group')
FROM shirudo.tree_changes WHERE tenant = 'acme' ORDER BY tenant, at;

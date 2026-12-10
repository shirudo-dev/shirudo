-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The tables after test/tree-server.sh. acme has deleted its tree and
-- its group and kept the tree its operator with a quote in his name
-- put and the three it added or put later, fleet-core where it was
-- added after its delete; the rows it deleted stay, removed, with what
-- they held. Each key has one row, in the tenant it enrolled into:
-- acme's, which it unbound, and umbrella's. umbrella's tree is the row put by hand, so the view, which
-- reads what the tables hold, shows it where the service refuses to.
-- The log has every change in the order it was made, and none for a
-- put that changed nothing or a change that was refused. The digests of
-- the tokens the test made differ from run to run, so the tokens are
-- counted: acme has its policy's and one of the two its operator made,
-- the other retired; capped has 16 and the one it retired; the row put
-- by hand stays as it was put.

SELECT 'trees';
SELECT tenant, tree_id, endpoint, reference, removed, put_by FROM shirudo.trees FINAL ORDER BY tenant, tree_id;
SELECT 'groups';
SELECT tenant, name, tree_id, removed, put_by FROM shirudo.deploy_groups FINAL
WHERE tenant != 'bulk' ORDER BY tenant, name;
SELECT 'nodes';
SELECT right(ak_name, 4), tenant, deploy_group, removed, put_by FROM shirudo.node_groups FINAL ORDER BY ak_name;
SELECT 'assignments';
SELECT right(ak_name, 4), tenant, deploy_group, tree_id, endpoint, reference, reported_tree_id
FROM shirudo.tree_assignments ORDER BY ak_name;
SELECT 'tokens';
SELECT tenant, source, removed, put_by, count() FROM shirudo.tenant_tokens FINAL
GROUP BY tenant, source, removed, put_by ORDER BY tenant, source, removed, put_by;
SELECT 'changes';
SELECT tenant, operator, action,
       multiIf(length(subject) IN (68, 100), right(subject, 4), length(subject) = 64, 'digest', subject), value,
       at > now() - INTERVAL 1 HOUR
FROM shirudo.tree_changes ORDER BY at, action, subject;
SELECT 'machines';
SELECT right(ek_name, 4), tenant, node_id, removed, put_by FROM shirudo.tenant_machines FINAL ORDER BY ek_name;
SELECT 'aws accounts';
SELECT account, tenant, role, regions, image_ids, require_tags, removed, put_by
FROM shirudo.tenant_aws_accounts FINAL ORDER BY account, tenant;
SELECT 'users';
SELECT sub, connector_id, user_id, operator FROM shirudo.users FINAL ORDER BY sub;
SELECT 'tenants';
SELECT tenant, created_by FROM shirudo.tenants FINAL ORDER BY tenant;
SELECT 'members';
SELECT sub, tenant, role, removed, put_by FROM shirudo.tenant_members FINAL ORDER BY sub, tenant;

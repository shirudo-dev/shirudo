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
-- put that changed nothing or a change that was refused.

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
SELECT 'changes';
SELECT tenant, operator, action, if(length(subject) = 68, right(subject, 4), subject), value,
       at > now() - INTERVAL 1 HOUR
FROM shirudo.tree_changes ORDER BY at, action, subject;

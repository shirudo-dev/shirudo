-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- Access for a service that reads on behalf of one tenant. A user with
-- the role shirudo_tenant_reader reads the rows of the tenant its query
-- names in the setting SQL_tenant and no other: the row policies below
-- filter every table with a tenant column, so a query that forgets its
-- WHERE tenant returns that tenant's rows, not every tenant's. A query
-- without SQL_tenant fails, and one with an empty SQL_tenant reads
-- nothing, since the rows of no tenant are those of test and loose
-- stacks. The service sets SQL_tenant to the tenant of its caller; the
-- policies do not check that it does.
--
-- Every user without the role, the jobs, the services that write, the
-- refreshes and the backend's own staff, keeps every row: a table with a
-- row policy is otherwise read by its policies alone. The user that
-- loads this file needs access management.

CREATE ROLE IF NOT EXISTS shirudo_tenant_reader;

-- What the queries of tools/xtop/sql/ read, and the tables under the
-- views among them, which a view reads as its caller.
GRANT SELECT ON shirudo.latest TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.node_tenants TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.node_label_items TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.node_labels TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.label_conflicts TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.merge_conformance TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.keepalive_latest TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.nodes TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.enrollments TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.label_sets TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.node_status TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.node_ops TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.node_vulns TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.tree_pubs TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.tree_ops TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.upatch_fixes TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.tree_op_sources TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.tree_merge_cursors TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.sbom_images TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.sbom_vulns TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.shield_catalog TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.kernel_vulns TO shirudo_tenant_reader;
GRANT SELECT ON shirudo.settings TO shirudo_tenant_reader;

-- Every table with a tenant column, granted or not, so that a grant
-- added later is filtered from the start.
CREATE ROW POLICY OR REPLACE shirudo_tenant ON
    shirudo.keepalive, shirudo.keepalive_latest, shirudo.rejected,
    shirudo.enrollments, shirudo.enrollment_records, shirudo.tenant_tokens,
    shirudo.label_sets, shirudo.tree_pubs, shirudo.tree_ops,
    shirudo.upatch_fixes, shirudo.tree_op_sources,
    shirudo.tree_merge_cursors, shirudo.shield_catalog, shirudo.trees,
    shirudo.deploy_groups, shirudo.node_groups, shirudo.tree_changes,
    shirudo.upatch_changes, shirudo.node_status, shirudo.node_ops,
    shirudo.node_sets, shirudo.history_contradictions, shirudo.node_vulns,
    shirudo.sbom_images, shirudo.sbom_vulns, shirudo.expected_builds,
    shirudo.tenants, shirudo.tenant_members, shirudo.tenant_machines,
    shirudo.tenant_aws_accounts
USING tenant != '' AND tenant = getSetting('SQL_tenant')
TO shirudo_tenant_reader;

-- shirudo.users has no tenant: an account is the tenant's to read when
-- it is a member there.
CREATE ROW POLICY OR REPLACE shirudo_tenant ON shirudo.users
USING sub IN (SELECT sub FROM shirudo.tenant_members
              WHERE tenant != '' AND tenant = getSetting('SQL_tenant')
                    AND removed = 0)
TO shirudo_tenant_reader;

-- shirudo.nodes has no tenant: a node is the tenant's when its key
-- enrolled there or its newest record was filed there, which the two
-- tables read here say under their own policies.
CREATE ROW POLICY OR REPLACE shirudo_tenant ON shirudo.nodes
USING ak_name IN (SELECT ak_name FROM shirudo.enrollments
                  WHERE tenant != '' AND tenant = getSetting('SQL_tenant'))
      OR ak_name IN (SELECT ak_name FROM shirudo.keepalive_latest
                     WHERE tenant != '' AND tenant = getSetting('SQL_tenant'))
TO shirudo_tenant_reader;

CREATE ROW POLICY OR REPLACE shirudo_unscoped ON
    shirudo.keepalive, shirudo.keepalive_latest, shirudo.rejected,
    shirudo.enrollments, shirudo.enrollment_records, shirudo.tenant_tokens,
    shirudo.label_sets, shirudo.tree_pubs, shirudo.tree_ops,
    shirudo.upatch_fixes, shirudo.tree_op_sources,
    shirudo.tree_merge_cursors, shirudo.shield_catalog, shirudo.trees,
    shirudo.deploy_groups, shirudo.node_groups, shirudo.tree_changes,
    shirudo.upatch_changes, shirudo.node_status, shirudo.node_ops,
    shirudo.node_sets, shirudo.history_contradictions, shirudo.node_vulns,
    shirudo.sbom_images, shirudo.sbom_vulns, shirudo.nodes,
    shirudo.expected_builds, shirudo.tenants, shirudo.tenant_members,
    shirudo.users, shirudo.tenant_machines, shirudo.tenant_aws_accounts
USING 1
TO ALL EXCEPT shirudo_tenant_reader;

-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The tables after test/upatch-server.sh. acme holds xfs-fix at 1.0.0
-- again, put by alice, with the advisories in byte order and the
-- selector's keys too; its 0.9.0 is removed with what it held, the
-- manifest pushed again; xfs-extents and the record with a quote stand.
-- umbrella's row is the one put by hand. The log has every change in
-- the order it was made, under an empty tree_id, and none for a put
-- that changed nothing or a change that was refused.

SELECT 'catalog';
SELECT tenant, reference, id, version, right(manifest_digest, 2), fixes, selector, description,
       removed, put_by
FROM shirudo.shield_catalog FINAL
WHERE tenant NOT IN ('', 'bulk') ORDER BY tenant, reference, id;
SELECT 'changes';
SELECT tenant, operator, action, tree_id, upatch, value, at > now() - INTERVAL 1 HOUR
FROM shirudo.upatch_changes ORDER BY at, action, upatch;

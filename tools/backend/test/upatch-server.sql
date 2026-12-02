-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The tables after test/upatch-server.sh. acme put xfs-fix at 1.0.0
-- again, with the advisories in byte order and the selector's keys
-- too, and deleted it and xfs-extents once no tree held them; its 0.9.0
-- is removed with what it held, the manifest pushed again; the record
-- with a quote stands. umbrella's row is the one put by hand. The log
-- has every change to the catalog in the order it was made, under an
-- empty tree_id, and none for a put that changed nothing or a change
-- that was refused. The rows about the trees follow, each later than
-- the one before it of its tree, with the version each names and the
-- last digits of the publication it extends and of the one it made.

SELECT 'catalog';
SELECT tenant, reference, id, version, right(manifest_digest, 2), fixes, selector, description,
       removed, put_by
FROM shirudo.shield_catalog FINAL
WHERE tenant NOT IN ('', 'bulk') ORDER BY tenant, reference, id;
SELECT 'changes';
SELECT tenant, operator, action, tree_id, upatch, value, at > now() - INTERVAL 1 HOUR
FROM shirudo.upatch_changes WHERE tree_id = '' ORDER BY at, action, upatch;
SELECT 'steps';
SELECT tenant, action, upatch, JSONExtractString(value, 'version'),
       right(JSONExtractString(value, 'parent'), 2),
       right(JSONExtractString(value, 'published', 'manifest_digest'), 2),
       at > lagInFrame(at, 1, toDateTime64(0, 3)) OVER (PARTITION BY tenant, tree_id ORDER BY at)
FROM shirudo.upatch_changes WHERE tree_id != '' ORDER BY tenant, tree_id, at;

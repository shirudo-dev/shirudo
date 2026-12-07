-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- What jobs/tree-ingest loaded in test/tree-ingest-merge.sh: for each
-- tenant, the source operation of each of the merged tree's three
-- operations, and a cursor for each of its three sources, at 64 zeros
-- for the one nothing is copied from yet. The tree's own rows are those
-- of any tree.

SELECT 'tree_op_sources';
SELECT tenant, tree_id, seq, src_tree_id, src_seq,
       substring(src_operation_digest, 1, 8)
FROM shirudo.tree_op_sources FINAL ORDER BY tenant, tree_id, seq;

SELECT 'tree_merge_cursors';
SELECT tenant, tree_id, generation, src_tree_id, src_seq,
       substring(src_history_root, 1, 8)
FROM shirudo.tree_merge_cursors FINAL
ORDER BY tenant, tree_id, generation, src_tree_id;

SELECT 'tree_pubs, tree_ops, upatch_fixes';
SELECT (SELECT count() FROM shirudo.tree_pubs FINAL),
       (SELECT count() FROM shirudo.tree_ops FINAL),
       (SELECT count() FROM shirudo.upatch_fixes FINAL);

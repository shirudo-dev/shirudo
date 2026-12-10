-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- What jobs/tree-ingest-all loaded in test/tree-ingest-all.sh: the
-- three segments and five operations of the walk for no tenant, for
-- acme and for globex, and nothing for initech.

SELECT 'tree_pubs';
SELECT tenant, tree_id, count() FROM shirudo.tree_pubs FINAL
GROUP BY tenant, tree_id ORDER BY tenant, tree_id;

SELECT 'tree_ops';
SELECT tenant, tree_id, count() FROM shirudo.tree_ops FINAL
GROUP BY tenant, tree_id ORDER BY tenant, tree_id;

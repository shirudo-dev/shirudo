-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The default user, which has not the role, reads every tenant's rows.

SELECT 'default', arraySort(groupArray(tenant)) FROM shirudo.node_status;
SELECT 'default', count() FROM shirudo.nodes;
DROP USER shirudo_query_test;

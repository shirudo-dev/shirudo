-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- 300 groups of a tenant of their own, g000 to g299, for a list that
-- one reply does not hold, and the newest records of the two nodes the
-- test binds: one names the tree fleet-base, the other fleet-old.

INSERT INTO shirudo.deploy_groups (tenant, name, tree_id, put_by)
SELECT 'bulk', concat('g', leftPad(toString(number), 3, '0')), 'fleet-base', 'setup'
FROM numbers(300);

INSERT INTO shirudo.keepalive_latest (ak_name, order_key, received, tree_id) VALUES
(concat('000b', repeat('a', 64)), 1, '2026-11-03 09:00:00.000', 'fleet-base'),
(concat('000b', repeat('b', 64)), 1, '2026-11-03 09:01:00.000', 'fleet-old');

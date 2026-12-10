-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- 300 groups of a tenant of their own, g000 to g299, for a list that
-- one reply does not hold, the enrollments of the two nodes the test
-- binds, a into acme and b into umbrella, the digests of the two
-- tenants' tokens, and the nodes' newest records:
-- one names the tree fleet-base, the other fleet-old.

INSERT INTO shirudo.deploy_groups (tenant, name, tree_id, put_by)
SELECT 'bulk', concat('g', leftPad(toString(number), 3, '0')), 'fleet-base', 'setup'
FROM numbers(300);

INSERT INTO shirudo.enrollments (ak_name, ek_name, node_id, source, tenant) VALUES
(concat('000b', repeat('a', 64)), '', 'node-a', 'setup', 'acme'),
(concat('000b', repeat('b', 64)), '', 'node-b', 'setup', 'umbrella');

INSERT INTO shirudo.tenant_tokens (token_sha256, tenant) VALUES
(lower(hex(SHA256('token-of-acme-0123456789abcdef'))), 'acme'),
(lower(hex(SHA256('token-of-umbrella-0123456789abcdef'))), 'umbrella');

INSERT INTO shirudo.keepalive_latest (ak_name, order_key, received, tree_id) VALUES
(concat('000b', repeat('a', 64)), 1, '2026-11-03 09:00:00.000', 'fleet-base'),
(concat('000b', repeat('b', 64)), 1, '2026-11-03 09:01:00.000', 'fleet-old');

-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- Node keys K1 of acme and G1 of globex, a row that names the key W1
-- under the ID of another, and the row of a key that was withdrawn.

INSERT INTO shirudo.node_keys (node_key, public_key, tenant)
SELECT lower(hex(SHA256(pair.1))), pair.2, pair.3
FROM (SELECT arrayJoin([('K1', 'K1', 'acme'), ('G1', 'G1', 'globex'), ('W0', 'W1', 'acme'), ('X1', '', 'acme')]) AS pair);

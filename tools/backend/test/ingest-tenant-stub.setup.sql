-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- Keys E1 to E5 enrolled into acme, N1 to N3 enrolled nowhere; acme's
-- and umbrella's tokens, and a token of acme's that was removed.

INSERT INTO shirudo.enrollments (ak_name, ek_name, node_id, source, tenant)
SELECT concat('000b', lower(hex(SHA256(ak)))), '', ak, 'setup', 'acme'
FROM (SELECT arrayJoin(['E1', 'E2', 'E3', 'E4', 'E5', 'E6', 'E7', 'E8']) AS ak);

INSERT INTO shirudo.tenant_tokens (token_sha256, tenant, removed) VALUES
(lower(hex(SHA256('token-of-acme-0123456789abcdef'))), 'acme', 0),
(lower(hex(SHA256('token-of-umbrella-0123456789abcdef'))), 'umbrella', 0),
(lower(hex(SHA256('old-token-of-acme-0123456789abcdef'))), 'acme', 1);

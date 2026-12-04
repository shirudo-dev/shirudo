-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The key of ak=QUtB enrolled into acme, and acme's token.

INSERT INTO shirudo.enrollments (ak_name, ek_name, node_id, source, tenant) VALUES
(concat('000b', lower(hex(SHA256('QUtB')))), '', 'node-a', 'setup', 'acme');

INSERT INTO shirudo.tenant_tokens (token_sha256, tenant) VALUES
(lower(hex(SHA256('token-of-acme-0123456789abcdef'))), 'acme');

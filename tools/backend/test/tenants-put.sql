-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The digests after test/tenants-put.sh. acme's first token is removed
-- and its second loaded; umbrella's is loaded once. Neither --check nor
-- a refused file loaded anything.

SELECT left(token_sha256, 4), tenant, removed FROM shirudo.tenant_tokens FINAL
ORDER BY token_sha256;
SELECT count() FROM shirudo.tenant_tokens;

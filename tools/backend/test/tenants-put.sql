-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The digests after test/tenants-put.sh. acme's first token is removed,
-- and its second since the last file named none for it; umbrella's is
-- loaded once. Neither --check nor a refused file loaded anything. The three rows of tokens made for
-- operators are as the test put them: the job wrote none of them.

SELECT left(token_sha256, 4), tenant, removed, source, put_by FROM shirudo.tenant_tokens FINAL
ORDER BY token_sha256;
SELECT source, count() FROM shirudo.tenant_tokens GROUP BY source ORDER BY source;

-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The catalog after test/shields-put.sh. The job loaded four rows,
-- ssl-fix at 1.0.0 and at 1.1.0 beside xfs-fix and probe, with the
-- digests without "sha256:", the fixes in byte order and the selectors
-- as compact JSON, under the empty tenant, not removed and put by no
-- one: the columns it does not name take their defaults. The refused
-- files loaded nothing. The three rows of the tenant acme follow.

SELECT tenant, reference, id, package, version, manifest_digest, fixes, selector, description,
       removed, put_by
FROM shirudo.shield_catalog FINAL
ORDER BY tenant, reference, id;

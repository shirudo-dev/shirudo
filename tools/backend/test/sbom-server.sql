-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The tables after test/sbom-server.sh. acme's fleet-os at 1.0 was
-- deleted with its scan's row and stored again, so it is pending under
-- the third hash; the image with a root and the second version are
-- pending as they were stored; early and broken have the rows of their
-- scans. umbrella has its own fleet-os and the row put by hand. The
-- findings are all there: a delete leaves them to the table's TTL.

SELECT 'images';
SELECT tenant, image_id, image_version, left(image_root, 10), sbom_format, right(sbom_sha256, 2),
       state, toUnixTimestamp(built_at), db_version, toUnixTimestamp(scanned_at) = 0
FROM shirudo.sbom_images FINAL ORDER BY tenant, image_id, image_version, image_root;
SELECT 'findings';
SELECT tenant, right(sbom_sha256, 2), count()
FROM shirudo.sbom_vulns GROUP BY tenant, sbom_sha256 ORDER BY tenant, sbom_sha256;

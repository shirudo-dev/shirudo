-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The tables after test/sbom-delete.sh. The job writes none: the one
-- scan between the deletes loaded the two images the store held then,
-- and their rows are still there after both left the store.

SELECT tenant, image_id, image_version, image_root, state
FROM shirudo.sbom_images FINAL
ORDER BY tenant, image_root;

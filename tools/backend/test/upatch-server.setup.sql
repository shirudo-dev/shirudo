-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- 70 versions of a upatch of a tenant of its own, 1.0.00 to 1.0.69,
-- and one version of a second upatch, for a list that one reply does
-- not hold; and a upatch as jobs/shields-put loads one, under the empty
-- tenant, which the service reads for no one.

INSERT INTO shirudo.shield_catalog
    (tenant, reference, id, package, version, manifest_digest, fixes, selector, description, put_by)
SELECT 'bulk', concat('oci://registry.example.com/bulk/xfs-fix:1.0.', v), 'xfs-fix', 'xfs-fix',
       concat('1.0.', v), repeat('0', 64), [], '{}', '', 'setup'
FROM (SELECT leftPad(toString(number), 2, '0') AS v FROM numbers(70));

INSERT INTO shirudo.shield_catalog
    (tenant, reference, id, package, version, manifest_digest, fixes, selector, description, put_by)
VALUES ('bulk', 'oci://registry.example.com/bulk/ssl-fix:1.0.0', 'ssl-fix', 'ssl-fix', '1.0.0',
        repeat('0', 64), [], '{}', '', 'setup');

INSERT INTO shirudo.shield_catalog
    (reference, id, package, version, manifest_digest, fixes, selector, description)
VALUES ('oci://registry.example.com/upatches/xfs-fix:9.0.0', 'xfs-fix', 'xfs-fix', '9.0.0',
        repeat('9', 64), [], '{}', 'loaded by shields-put');

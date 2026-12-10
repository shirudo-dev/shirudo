-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- One row per shield of a tenant in shirudo.shield_catalog for the
-- shields view of tools/xtop, at the version put last: the reference and
-- manifest digest bpm tree append takes it by, its selector, the
-- advisories it fixes with their severity and the tenant's nodes they
-- leave exposed, and the tenant's trees whose newest operation of it is
-- an add. A row a delete put again with removed set is no shield. A
-- shield two tenants have under one id is two rows. An advisory takes
-- its severity and package from kernel_vulns, which every tenant shares,
-- else from the tenant's own sbom_vulns. Times are epoch milliseconds.

WITH
newest AS
(
    SELECT
        tenant,
        id,
        argMax(reference, put_at) AS reference,
        argMax(package, put_at) AS package,
        argMax(version, put_at) AS version,
        argMax(manifest_digest, put_at) AS manifest_digest,
        argMax(fixes, put_at) AS fixes,
        argMax(selector, put_at) AS selector,
        argMax(description, put_at) AS description,
        max(put_at) AS last_put,
        count() AS versions
    FROM shirudo.shield_catalog FINAL
    WHERE removed = 0
    GROUP BY tenant, id
),
in_trees AS
(
    SELECT tenant, id, arraySort(groupArray(tree_id)) AS trees
    FROM
    (
        SELECT tenant, tree_id, id, argMax(op, seq) AS newest_op
        FROM shirudo.tree_ops FINAL
        GROUP BY tenant, tree_id, id
    )
    WHERE newest_op = 'add'
    GROUP BY tenant, id
),
kernel AS
(
    SELECT vuln_id, any(severity) AS severity
    FROM shirudo.kernel_vulns FINAL
    GROUP BY vuln_id
),
sbom AS
(
    SELECT tenant, vuln_id, any(severity) AS severity, any(package) AS package
    FROM shirudo.sbom_vulns
    GROUP BY tenant, vuln_id
),
exposure AS
(
    SELECT tenant, vuln_id, uniqIf(ak_name, exposure NOT IN ('shielded', 'none', 'unknown')) AS exposed
    FROM shirudo.node_vulns
    WHERE vuln_id != ''
    GROUP BY tenant, vuln_id
),
fixes AS
(
    SELECT tenant, id, advisory FROM newest ARRAY JOIN fixes AS advisory
),
advisories AS
(
    -- An advisory both tables know is the kernel's.
    SELECT
        fx.tenant AS tenant,
        fx.id AS id,
        arraySort(groupArray(tuple(
            fx.advisory,
            ifNull(if(k.vuln_id != '', k.severity, sb.severity), ''),
            ifNull(if(k.vuln_id != '', 'linux', sb.package), ''),
            ifNull(if(k.vuln_id != '', 'kernel', if(sb.vuln_id != '', 'sbom', '')), ''),
            ifNull(e.exposed, 0)))) AS advisories
    FROM fixes AS fx
    LEFT JOIN kernel AS k ON k.vuln_id = fx.advisory
    LEFT JOIN sbom AS sb ON sb.tenant = fx.tenant AND sb.vuln_id = fx.advisory
    LEFT JOIN exposure AS e ON e.tenant = fx.tenant AND e.vuln_id = fx.advisory
    GROUP BY tenant, id
)
SELECT
    n.tenant AS tenant,
    n.id AS id,
    n.package AS package,
    n.version AS version,
    n.reference AS reference,
    n.manifest_digest AS manifest_digest,
    n.selector AS selector,
    n.description AS description,
    toUnixTimestamp64Milli(n.last_put) AS put_ms,
    n.versions AS versions,
    a.advisories AS advisories,
    t.trees AS trees
FROM newest AS n
LEFT JOIN advisories AS a ON a.tenant = n.tenant AND a.id = n.id
LEFT JOIN in_trees AS t ON t.tenant = n.tenant AND t.id = n.id
ORDER BY tenant, id

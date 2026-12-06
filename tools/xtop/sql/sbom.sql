-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- One row per finding of a tenant, an advisory in a package, over the
-- nodes of that tenant it affects in node_vulns, for the SBOM view of
-- tools/xtop: how many of them the upatch linked to it shields, and
-- every affected node with its exposure. A finding two tenants have is
-- two rows, each counting only its tenant's nodes. total is the number
-- of the tenant's nodes in node_status.

WITH
totals AS
(
    SELECT tenant, uniq(ak_name) AS total
    FROM shirudo.node_status
    GROUP BY tenant
)
SELECT
    v.tenant AS tenant,
    v.vuln_id AS vuln_id,
    v.package AS package,
    any(v.severity) AS severity,
    toString(any(v.source)) AS source,
    any(v.fixed) AS fixed,
    arraySort(groupUniqArray(v.installed)) AS installed,
    uniq(v.ak_name) AS affected,
    ifNull(any(t.total), 0) AS total,
    anyIf(v.upatch_id, v.upatch_id != '') AS upatch_id,
    uniqIf(v.ak_name, v.exposure = 'shielded') AS shielded,
    uniqIf(v.ak_name, v.exposure = 'shield_pending') AS pending,
    uniqIf(v.ak_name, v.exposure IN ('shield_module_absent', 'shield_excludes_node')) AS idle,
    uniqIf(v.ak_name, v.exposure = 'shield_withdrawn') AS withdrawn,
    uniqIf(v.ak_name, v.exposure = 'exposed_no_shield') AS unshielded,
    max(v.sbom_stale) AS stale,
    arraySort(groupArray(tuple(v.node_id, v.ak_name, toString(v.exposure), v.image_id, v.image_version,
                               v.installed, toString(v.binding), toString(v.status)))) AS nodes
FROM shirudo.node_vulns AS v
LEFT JOIN totals AS t ON t.tenant = v.tenant
WHERE v.vuln_id != ''
GROUP BY v.tenant, v.vuln_id, v.package
ORDER BY tenant, vuln_id, package

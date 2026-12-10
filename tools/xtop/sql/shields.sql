-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- One row per upatch of every tree of every tenant for the shields view
-- of tools/xtop, two tenants' trees of one tree_id apart:
-- its newest operation, the advisories the newest add of it fixes with
-- their severity and package, the images that carry them, and how the
-- nodes following the tree came out of the newest operation, from their
-- history in node_ops. A node whose record has not reached that
-- operation is pending. An advisory takes its severity and package from
-- kernel_vulns, which every tenant shares, else from the tenant's own
-- sbom_vulns. Times are epoch milliseconds.

WITH
shields AS
(
    SELECT
        tenant,
        tree_id,
        id,
        max(o.seq) AS newest_seq,
        argMax(o.op, o.seq) AS newest_op,
        maxIf(o.seq, o.op = 'add') AS add_seq,
        count() AS ops,
        argMax(o.manifest_digest, o.seq) AS newest_manifest,
        argMax(o.repository, o.seq) AS newest_repository,
        argMax(o.selector, o.seq) AS newest_selector
    FROM shirudo.tree_ops AS o FINAL
    GROUP BY tenant, tree_id, id
),
published AS
(
    SELECT s.tenant AS tenant, s.tree_id AS tree_id, s.id AS id, min(p.published_at) AS published_at
    FROM shields AS s
    INNER JOIN shirudo.tree_pubs AS p FINAL ON p.tenant = s.tenant AND p.tree_id = s.tree_id
    WHERE p.head_seq >= s.newest_seq
    GROUP BY tenant, tree_id, id
),
fixes AS
(
    SELECT DISTINCT s.tenant AS tenant, s.tree_id AS tree_id, s.id AS id, f.advisory AS advisory
    FROM shields AS s
    INNER JOIN shirudo.upatch_fixes AS f FINAL
        ON f.tenant = s.tenant AND f.tree_id = s.tree_id AND f.id = s.id AND f.seq = s.add_seq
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
    SELECT
        tenant,
        upatch_id,
        vuln_id,
        uniqIf(ak_name, exposure = 'shielded') AS shielded,
        uniqIf(ak_name, exposure NOT IN ('shielded', 'none', 'unknown')) AS exposed,
        arraySort(groupUniqArrayIf(concat(image_id, ' ', image_version), image_id != '')) AS images
    FROM shirudo.node_vulns
    WHERE vuln_id != ''
    GROUP BY tenant, upatch_id, vuln_id
),
advisories AS
(
    SELECT
        fx.tenant AS tenant,
        fx.tree_id AS tree_id,
        fx.id AS id,
        -- An advisory both tables know is the kernel's.
        arraySort(groupArray(tuple(
            fx.advisory,
            ifNull(if(k.vuln_id != '', k.severity, sb.severity), ''),
            ifNull(if(k.vuln_id != '', 'linux', sb.package), ''),
            ifNull(if(k.vuln_id != '', 'kernel', if(sb.vuln_id != '', 'sbom', '')), ''),
            e.shielded, e.exposed))) AS advisories,
        arraySort(arrayDistinct(arrayFlatten(groupArray(e.images)))) AS images
    FROM fixes AS fx
    LEFT JOIN kernel AS k ON k.vuln_id = fx.advisory
    LEFT JOIN sbom AS sb ON sb.tenant = fx.tenant AND sb.vuln_id = fx.advisory
    LEFT JOIN exposure AS e ON e.tenant = fx.tenant AND e.upatch_id = fx.id AND e.vuln_id = fx.advisory
    GROUP BY tenant, tree_id, id
),
history AS
(
    SELECT tenant, ak_name, tree_id, seq, code
    FROM shirudo.node_ops FINAL
),
rollout AS
(
    SELECT
        s.tenant AS tenant,
        s.tree_id AS tree_id,
        s.id AS id,
        uniq(l.ak_name) AS nodes,
        uniqIf(l.ak_name, h.code = 1) AS applied,
        uniqIf(l.ak_name, h.code = 2) AS not_selected,
        uniqIf(l.ak_name, h.code = 3) AS no_target,
        uniqIf(l.ak_name, ifNull(l.last_seq, 0) < s.newest_seq) AS pending
    FROM shields AS s
    INNER JOIN (SELECT tenant, ak_name, assumeNotNull(tree_id) AS tree_id, last_seq
                FROM shirudo.latest WHERE tree_id IS NOT NULL) AS l
        ON l.tenant = s.tenant AND l.tree_id = s.tree_id
    LEFT JOIN history AS h
        ON h.tenant = s.tenant AND h.ak_name = l.ak_name AND h.tree_id = s.tree_id AND h.seq = s.newest_seq
    GROUP BY tenant, tree_id, id
)
SELECT
    s.tenant AS tenant,
    s.tree_id AS tree_id,
    s.id AS id,
    s.newest_seq AS seq,
    toString(s.newest_op) AS op,
    s.add_seq AS add_seq,
    s.ops AS ops,
    s.newest_manifest AS manifest_digest,
    s.newest_repository AS repository,
    s.newest_selector AS selector,
    toUnixTimestamp64Milli(p.published_at) AS published_ms,
    a.advisories AS advisories,
    a.images AS images,
    r.nodes AS nodes,
    r.applied AS applied,
    r.not_selected AS not_selected,
    r.no_target AS no_target,
    r.pending AS pending
FROM shields AS s
LEFT JOIN published AS p ON p.tenant = s.tenant AND p.tree_id = s.tree_id AND p.id = s.id
LEFT JOIN advisories AS a ON a.tenant = s.tenant AND a.tree_id = s.tree_id AND a.id = s.id
LEFT JOIN rollout AS r ON r.tenant = s.tenant AND r.tree_id = s.tree_id AND r.id = s.id
ORDER BY tenant, tree_id, id

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# The two queries the SBOM view of tools/xtop sends, over the rows of
# xtop-nodes.setup.sql, with the names and types of their columns, which
# the view reads by name: the findings with the nodes they affect, and
# the images. The time of the scan changes from run to run and is left
# out. Then a node on a build the store does not have, a node of
# another tenant, and an image the SBOM service stored that no scan has
# read: pending, never scanned and not stale.

xtop=$(dirname "$0")/../../xtop/sql

# query <file> <outer select> [<order>]: run a query of the view inside a
# select that leaves out what changes.
query()
{
	{
		printf '%s\n' "$2 FROM ("
		sed '/^--/d' "$xtop/$1"
		printf '%s\n' ") ${3:-} FORMAT TSVWithNamesAndTypes"
	} | $CLICKHOUSE_CLIENT
}

query sbom.sql 'SELECT *'
query sbom-images.sql 'SELECT * EXCEPT (scanned_ms), scanned_ms > 0 AS scanned'

# A node on a build of that image whose root the store does not have is
# counted on a no_sbom row of its own, not on the stored build's.
$CLICKHOUSE_CLIENT --query "INSERT INTO shirudo.checked
	(host_name, body, ok, ak_name, ak_public, reset_count, clock)
	SELECT 'edge-03', replaceOne(body,
		'a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c',
		'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'),
		1, '000b0f', 'QUtG', 1, 1000
	FROM shirudo.keepalive FINAL WHERE ak_name = '000b23602ab98bfb'"
query sbom-images.sql 'SELECT image_id, image_version, image_root, state, nodes' \
	'ORDER BY image_root'

# A node of the tenant acme on node A's record has the kernel advisory
# too: the finding is a row of acme's of its own, counting acme's one
# node of one, beside that of no tenant, and the image it runs is a
# no_sbom row of acme's, as the SBOM stored for no tenant is not acme's.
$CLICKHOUSE_CLIENT --query "INSERT INTO shirudo.checked
	(host_name, body, ok, ak_name, ak_public, reset_count, clock, tenant)
	SELECT 'acme-01', body, 1, '000b10', 'QUtH', 1, 1000, 'acme'
	FROM shirudo.keepalive FINAL WHERE ak_name = '000b23602ab98bfb'" </dev/null
for view in node_ops_mv node_status_mv node_vulns_mv; do
	$CLICKHOUSE_CLIENT --query "SYSTEM REFRESH VIEW shirudo.$view" </dev/null
	$CLICKHOUSE_CLIENT --query "SYSTEM WAIT VIEW shirudo.$view" </dev/null
done
query sbom.sql 'SELECT tenant, vuln_id, affected, total, arrayMap(n -> n.2, nodes) AS keys' \
	"WHERE vuln_id = 'EXAMPLE-0101' ORDER BY tenant"
query sbom-images.sql 'SELECT tenant, image_id, image_version, image_root, state, nodes' \
	'ORDER BY tenant, image_root'

# A pending image has the SBOM's hash and no scan: scanned_ms is 0, and
# it is not stale, however old sbom_stale_seconds makes a scan.
$CLICKHOUSE_CLIENT --query "INSERT INTO shirudo.sbom_images
	(tenant, image_id, image_version, image_root, sbom_sha256, state, built_at, scanned_at)
	VALUES ('acme', 'fleet-os', '2026.12.1', '', repeat('c', 64), 'pending', '2026-12-01 08:00:00', 0)" </dev/null
query sbom-images.sql 'SELECT tenant, image_version, state, scanned_ms, stale, vulns, nodes' \
	"WHERE state = 'pending'"

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# The query the shields view of tools/xtop sends, over the rows of
# xtop-nodes.setup.sql, with the names and types of its columns, which
# the view reads by name. The publication time changes from run to run
# and is left out. Then a tree of another tenant under the same tree_id.

query=$(dirname "$0")/../../xtop/sql/shields.sql

{
	printf '%s\n' "SELECT * EXCEPT (published_ms), published_ms > 0 AS published"
	printf '%s\n' "FROM ("
	sed '/^--/d' "$query"
	printf '%s\n' ") ORDER BY tenant, tree_id, id FORMAT TSVWithNamesAndTypes"
} | $CLICKHOUSE_CLIENT

# The tenant acme publishes a tree of the same tree_id, whose one
# operation adds ssl-fix for the openssl advisory. Its row is acme's
# own, and knows neither the severity nor the package of the advisory,
# which only the SBOM of no tenant has.
$CLICKHOUSE_CLIENT --multiquery </dev/null "
INSERT INTO shirudo.tree_pubs (tenant, tree_id, generation, manifest_digest, parent_manifest_digest, head_seq, published_at)
VALUES ('acme', 'fleet-base', 1, repeat('a', 64), repeat('0', 64), 1, now64(3));
INSERT INTO shirudo.tree_ops (tenant, tree_id, seq, op, id, selector, repository, manifest_digest, layer_digest, payload_sha256, operation_digest)
VALUES ('acme', 'fleet-base', 1, 'add', 'ssl-fix', '{}', 'oci://registry.example.com/acme/fleet-base',
        repeat('b', 64), repeat('c', 64), repeat('d', 64), repeat('e', 64));
INSERT INTO shirudo.upatch_fixes (tenant, tree_id, seq, id, advisory, source)
VALUES ('acme', 'fleet-base', 1, 'ssl-fix', 'EXAMPLE-0202', 'fixes');"
{
	printf '%s\n' "SELECT tenant, tree_id, id, seq, advisories, nodes FROM ("
	sed '/^--/d' "$query"
	printf '%s\n' ") WHERE id = 'ssl-fix' ORDER BY tenant FORMAT TSVWithNamesAndTypes"
} | $CLICKHOUSE_CLIENT

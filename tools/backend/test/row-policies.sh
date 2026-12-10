#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# The row policies of sql/60-access.sql, read by a user with the role
# shirudo_tenant_reader over the rows of row-policies.setup.sql. As acme
# and as globex the user reads that tenant's rows of every table it may
# read, with no WHERE tenant, and every query of tools/xtop/sql/ runs and
# returns that tenant's rows alone. A query without SQL_tenant fails, one
# with an empty SQL_tenant reads nothing, and a table the role has no
# grant on is refused. The default user, without the role, reads every
# tenant's rows.

set -eu

xtop=$(dirname "$0")/../../xtop/sql

# shellcheck disable=SC2086 # a command with its options, to be split
$CLICKHOUSE_CLIENT --multiquery <<-SQL
	SYSTEM REFRESH VIEW shirudo.node_status_mv;
	SYSTEM WAIT VIEW shirudo.node_status_mv;
	SYSTEM REFRESH VIEW shirudo.node_vulns_mv;
	SYSTEM WAIT VIEW shirudo.node_vulns_mv;
	DROP USER IF EXISTS shirudo_query_test;
	CREATE USER shirudo_query_test IDENTIFIED WITH plaintext_password BY 'test';
	GRANT shirudo_tenant_reader TO shirudo_query_test;
SQL

# reader <tenant or -> <query>: run a query as the reader, as <tenant>,
# or without SQL_tenant for "-".
reader()
{
	if [ "$1" = - ]; then
		# shellcheck disable=SC2086
		$CLICKHOUSE_CLIENT --user shirudo_query_test --password test \
			--query "$2" </dev/null
	else
		# shellcheck disable=SC2086
		$CLICKHOUSE_CLIENT --user shirudo_query_test --password test \
			--param_t="$1" --query "$2 SETTINGS SQL_tenant = {t:String}" </dev/null
	fi
}

tables='keepalive_latest enrollments node_status node_vulns tree_pubs sbom_images sbom_vulns'
for tenant in acme globex; do
	echo "as $tenant"
	for table in $tables; do
		reader "$tenant" "SELECT '$table', arraySort(groupArray(tenant)) FROM shirudo.$table"
	done
	reader "$tenant" "SELECT 'nodes', arraySort(groupArray(ak_name)) FROM shirudo.nodes"
	reader "$tenant" "SELECT 'node_tenants', arraySort(groupArray(node_id)) FROM shirudo.node_tenants"
	reader "$tenant" "SELECT 'latest', arraySort(groupArray(node_id)) FROM shirudo.latest"
	for query in "$xtop"/*.sql; do
		name=${query##*/}
		reader "$tenant" "SELECT '$name', count() FROM ($(sed '/^--/d' "$query"))"
	done
done

# refused <what> <tenant or -> <query>: run a query the server must
# refuse, and name the error it gives.
refused()
{
	what=$1
	shift
	if error=$(reader "$@" 2>&1 >/dev/null); then
		echo "$what: not refused"
	else
		printf '%s: %s\n' "$what" "$(printf '%s\n' "$error" |
			sed -n 's/.*(\([A-Z_]*\))$/\1/p' | head -n 1)"
	fi
}

refused 'no SQL_tenant' - 'SELECT count() FROM shirudo.node_status'
reader '' "SELECT 'empty SQL_tenant', count() FROM shirudo.node_status"
refused 'tenant_tokens' acme 'SELECT count() FROM shirudo.tenant_tokens'

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# A stored `bpm tree show` output of a merged tree,
# test/tree-show-merge.json, loads the operation each of its operations
# copies and how far it has copied each source, for tenant acme and
# again for tenant globex, and a second run adds nothing. A reader of
# tenant acme sees its own rows of the two tables and of
# shirudo.merge_conformance alone. A from in a
# tree without a merge, one that names no source of the merge, and a
# merge without sources are refused with nothing loaded.

set -eu

test=$(cd "$(dirname "$0")" && pwd)
job=$test/../jobs/tree-ingest
show=$test/tree-show-merge.json

query()
{
	# shellcheck disable=SC2086 # a command with its options, to be split
	$CLICKHOUSE_CLIENT --query "$1" </dev/null
}

rows()
{
	query "SELECT (SELECT count() FROM shirudo.tree_op_sources FINAL),
		      (SELECT count() FROM shirudo.tree_merge_cursors FINAL)"
}

"$job" --tenant acme --input "$show" 2>&1
rows
"$job" --tenant acme --input "$show" 2>&1
"$job" --tenant globex --input "$show" 2>&1
rows

# refused <sed script>: the job refuses the output so changed.
refused()
{
	if sed "$1" "$show" | "$job" --tenant initech --input - 2>&1; then
		echo 'loaded, and should have been refused'
	fi
}

refused 's/"merge":{[^]]*]},//'
refused 's/"from":{"tree_id":"fleet-net"/"from":{"tree_id":"fleet-other"/'
refused 's/"merge":{"sources":\[[^]]*\]}/"merge":{"sources":[]}/'
refused 's/"tree_id":"fleet-edge"/"tree_id":"fleet-all"/'
echo 'rows after the refusals:'
rows

# shellcheck disable=SC2086
$CLICKHOUSE_CLIENT --multiquery <<-SQL
	DROP USER IF EXISTS shirudo_merge_test;
	CREATE USER shirudo_merge_test IDENTIFIED WITH plaintext_password BY 'test';
	GRANT shirudo_tenant_reader TO shirudo_merge_test;
SQL
echo 'as acme:'
for table in tree_op_sources tree_merge_cursors merge_conformance; do
	# shellcheck disable=SC2086
	$CLICKHOUSE_CLIENT --user shirudo_merge_test --password test \
		--param_t=acme --query "SELECT '$table', count(),
			arraySort(groupUniqArray(tenant))
			FROM shirudo.$table
			SETTINGS SQL_tenant = {t:String}" </dev/null
done

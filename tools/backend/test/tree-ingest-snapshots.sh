#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# A stored `bpm tree show --walk --snapshots` output of a tree in three
# segments and a head, test/tree-show-snapshots.json, loads the snapshot
# each segment names. A walk read while the registry did not hold a
# snapshot loads its segment without it, a later walk that has the
# snapshot adds it to the segment loaded before, and a walk read again
# adds no row. The same tree loads with its snapshots for tenant acme.
# A snapshot that is not the one its segment names is refused, and
# another manifest for a snapshot that is loaded, each without a row
# inserted. The stub of `bpm tree show` is given --walk --snapshots.

set -eu

test=$(cd "$(dirname "$0")" && pwd)
job=$test/../jobs/tree-ingest
show=$test/tree-show-snapshots.json

query()
{
	# shellcheck disable=SC2086 # a command with its options, to be split
	$CLICKHOUSE_CLIENT --query "$1"
}

rows()
{
	query "SELECT (SELECT count() FROM shirudo.tree_pubs),
		      (SELECT count() FROM shirudo.tree_ops),
		      (SELECT count() FROM shirudo.tree_snapshots)"
}

# refused <what> <sed expression>...: the stored output, edited, must be
# refused with status 1.
refused()
{
	what=$1
	shift
	status=0
	sed "$@" "$show" | "$job" --input - 2>&1 || status=$?
	printf '%s: status %d\n' "$what" "$status"
	[ "$status" -eq 1 ]
}

head -n 2 "$show" | sed '2s/,"snapshot":{"schema".*/,"snapshot":null}/' |
	"$job" --input - 2>&1
rows

STUB_SHOW_OUTPUT=$show "$job" --shirudo "$test/stub-shirudo.sh" \
	--cert /certs/operator.pem \
	oci://registry.example.com/shirudo/fleet-snapshots 2>&1
rows

"$job" --input "$show" 2>&1
rows

named='"snapshot":{"manifest_digest":"sha256:[0-9a-f]*","operations":3}'
refused 'not an object' -e '3s/,"snapshot":{"schema".*/,"snapshot":[]}/'
refused 'a snapshot the segment does not name' -e "3s/,$named//"
refused 'snapshot schema 2' -e '3s/,"snapshot":{"schema":1/,"snapshot":{"schema":2/'
refused 'the snapshot of another tree' \
	-e '3s/,"snapshot":{"schema":1,"tree_id":"fleet-snapshots"/,"snapshot":{"schema":1,"tree_id":"fleet-base"/'
refused 'the snapshot at another seq' \
	-e '3s/"tree_id":"fleet-snapshots","seq":5/"tree_id":"fleet-snapshots","seq":3/'
refused 'another number of operations' \
	-e '3s/\("snapshot":{"manifest_digest":"sha256:[0-9a-f]*","operations":\)3/\12/'
refused 'operations not in rising seq' \
	-e '3s/\(,"snapshot":{.*\){"seq":4,/\1{"seq":2,/'
refused 'an operation past the snapshot' \
	-e '3s/\(,"snapshot":{.*\){"seq":5,/\1{"seq":6,/'
refused 'no seq in an operation' \
	-e '3s/\(,"snapshot":{.*\){"seq":5,/\1{/'
refused 'another manifest for a loaded snapshot' \
	-e '3s/\("snapshot":{"manifest_digest":"sha256:\)[0-9a-f]\{4\}/\10000/'
echo 'rows after the refusals:'
rows

"$job" --tenant acme --input "$show" 2>&1

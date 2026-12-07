#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatch-server: the upatch service keeps a catalog of upatches per
# tenant. A put again changes nothing; a version put again with another
# description or manifest replaces its row; a second version stands
# beside the first, and a read without a version finds the one put
# last; a version is kept under one reference; a delete names the
# version unless the upatch has one, and a deleted version can be put
# again; a tenant reads and changes its own upatches only, and no tenant
# those jobs/shields-put loaded; a list is cut at 64 entries and goes on
# after an id and a version; a value keeps its characters on its way
# through a query parameter, an array of advisories too; and a row put
# past the service that is not in its form is an error, never an
# answer. Then the rows about a tree: what the service knows of one
# after each step of creating it, adding two upatches, deleting one and
# starting a change it does not end, a change that failed, a tree of
# another tenant under the same name, a merged tree with a merge made
# and one that failed and the trees that merge a tree, a version a tree
# holds kept in the catalog until the tree lets go of it, and a row
# about a tree put past the service. The crate's test program upatch-server-store does
# what the service does once it has checked a call, over ClickHouse's
# HTTP interface.
#
#   UPATCH_SERVER_STORE  that program. Default: the one cargo built in
#                         enroll-server/target/debug.

set -eu

test=$(cd "$(dirname "$0")" && pwd)
store=${UPATCH_SERVER_STORE:-$test/../enroll-server/target/debug/upatch-server-store}

[ -x "$store" ] || {
	echo 'upatch-server-store is not built; run cargo build in tools/backend/enroll-server'
	exit 77
}
[ -n "${CLICKHOUSE_URL:-}" ] || {
	echo 'CLICKHOUSE_URL does not name the HTTP interface'
	exit 77
}

registry=oci://registry.example.com

# run <what> <command>...: run a command, then name its status.
run()
{
	what=$1
	shift
	status=0
	"$@" 2>&1 || status=$?
	printf '%s: status %d\n' "$what" "$status"
}

# record <repository> <version> <digest> [<members>]: the body of a put.
record()
{
	printf '{"schema": "shirudo.upatch.record/1", "reference": "%s/%s:%s", "manifest_digest": "sha256:%064d"%s}' \
		"$registry" "$1" "$2" "$3" "${4:-}"
}

acme()
{
	"$store" acme alice "$@"
}

umbrella()
{
	"$store" umbrella bob "$@"
}

# The first, the 64th and the last line of a list of the 71 versions
# the setup put, and how many lines it has.
ends()
{
	"$store" bulk carol list "$@" | sed -n '1p;64p;$p'
}

lines()
{
	"$store" bulk carol list "$@" | wc -l
}

first=$(record acme/xfs-fix 1.0.0 1 ', "fixes": ["EXAMPLE-0202", "EXAMPLE-0101"], "selector": {"labels": {"role": ["edge"]}, "architecture": ["x86_64"]}, "description": "xfs-fix at 1.0.0"')
run 'a upatch' acme put xfs-fix "$first"
run 'the upatch again' acme put xfs-fix "$first"
run 'read back' acme get xfs-fix
run 'a second version' acme put xfs-fix "$(record acme/xfs-fix 0.9.0 2)"
run 'the version put last' acme get xfs-fix
run 'the first version' acme get xfs-fix 1.0.0
run 'a version it does not have' acme get xfs-fix 2.0.0
run 'a upatch it does not have' acme get ssl-fix
run 'the version under another reference' acme put xfs-fix "$(record acme/mirror/xfs-fix 1.0.0 1)"
run 'the version with another manifest' acme put xfs-fix "$(record acme/xfs-fix 0.9.0 3 ', "description": "pushed again"')"
run 'read back' acme get xfs-fix 0.9.0
run 'another upatch of the package' acme put xfs-extents "$(record acme/xfs-fix 1.0.0 1)"

run 'the same upatch in another tenant' umbrella put xfs-fix "$(record umbrella/xfs-fix 1.0.0 4)"
run 'the upatches of acme' acme list
run 'the upatches of umbrella' umbrella list
run 'what shields-put loaded, for a tenant' acme get xfs-fix 9.0.0

run 'a delete without a version' acme delete xfs-fix
run 'a delete of a version' acme delete xfs-fix 1.0.0
run 'the delete again' acme delete xfs-fix 1.0.0
run 'the upatch now' acme get xfs-fix
run 'a delete of the version left' acme delete xfs-fix
run 'nothing left' acme get xfs-fix
run 'the upatch of the other tenant' umbrella get xfs-fix
run 'the version put again' acme put xfs-fix "$first"
run 'the upatches of acme now' acme list

# One list holds 64 entries and says that more follow.
run 'a list that is cut' ends
run 'its lines' lines
run 'the rest of it' ends xfs-fix/1.0.62
run 'its lines' lines xfs-fix/1.0.62

# Values with the characters a query parameter escapes.
quoted=$(record acme/quote 1.0.0 5 ', "fixes": ["GHSA-x:1_2.3"], "selector": {"labels": {"owner": ["o'"'"'brien \\ \"q\""]}}, "description": "o'"'"'brien \\ é \"q\""')
run 'a record with a quote' "$store" acme "o'brien \\ é" put quote "$quoted"
run 'read back' acme get quote

# A row put past the service, with a selector that is not in its form.
# shellcheck disable=SC2086 # a command with its options, to be split
$CLICKHOUSE_CLIENT --query "INSERT INTO shirudo.shield_catalog
	(tenant, reference, id, package, version, manifest_digest, fixes, selector, description, put_by)
	VALUES ('umbrella', '$registry/umbrella/xfs-fix:1.0.0', 'xfs-fix', 'xfs-fix', '1.0.0',
	repeat('4', 64), [], '{\"b\": 1, \"a\": 2}', '', 'by hand')" </dev/null
run 'a row the service did not write' umbrella get xfs-fix
run 'listed by its tenant' umbrella list

# The rows about a tree, as a change to it writes them, and what the
# service reads back from them.
place=$registry/acme/trees/qa-observe
# digest <n>: a manifest digest that ends in <n>.
digest()
{
	printf 'sha256:%064d' "$1"
}

# entry <version> <parent> [<published>]: the value of a row about a
# upatch, made from xfs-fix or ssl-fix by the name in $upatch.
entry()
{
	printf '{"version": "%s", "reference": "%s/acme/%s:%s", "package_digest": "%s", "parent": "%s"%s}' \
		"$1" "$registry" "$upatch" "$1" "$(digest 1)" "$(digest "$2")" "${3:-}"
}

# published <generation> <seq> <digest>: what a .done row adds.
published()
{
	printf ', "published": {"manifest_digest": "%s", "generation": %d, "head_seq": %d}' \
		"$(digest "$3")" "$1" "$2"
}

run 'a tree it knows nothing of' acme tree qa-observe
created='{"endpoint": "'$place'", "accepts": ["Fleet_1", "qa-base"]'
run 'a tree to be created' acme step qa-observe tree.create '' "$created}"
run 'while it is' acme tree qa-observe
run 'created' acme step qa-observe tree.create.done '' "$created$(published 1 0 10)}"
run 'the tree' acme tree qa-observe
upatch=xfs-fix
run 'a upatch to be added' acme step qa-observe upatch.add xfs-fix "$(entry 1.0.0 10)"
run 'while it is' acme tree qa-observe
run 'added' acme step qa-observe upatch.add.done xfs-fix "$(entry 1.0.0 10 "$(published 2 1 11)")"
upatch=ssl-fix
run 'a second' acme step qa-observe upatch.add ssl-fix "$(entry 2.0.0 11)"
run 'added' acme step qa-observe upatch.add.done ssl-fix "$(entry 2.0.0 11 "$(published 3 2 12)")"
run 'the tree with both' acme tree qa-observe
run 'a version a tree holds' acme delete xfs-fix 1.0.0
run 'the version in no tree' acme delete xfs-extents
upatch=xfs-fix
run 'a third that fails' acme step qa-observe upatch.add xfs-fix "$(entry 1.1.0 12)"
run 'failed' acme step qa-observe upatch.add.failed xfs-fix "$(entry 1.1.0 12)"
run 'the tree as it was' acme tree qa-observe
run 'the first to be deleted' acme step qa-observe upatch.delete xfs-fix "$(entry 1.0.0 12)"
run 'deleted' acme step qa-observe upatch.delete.done xfs-fix "$(entry 1.0.0 12 "$(published 4 3 13)")"
run 'the tree without it' acme tree qa-observe
run 'the version, now in no tree' acme delete xfs-fix 1.0.0
run 'added again, and not ended' acme step qa-observe upatch.add xfs-fix "$(entry 1.1.0 13)"
run 'the tree with a change open' acme tree qa-observe
run 'the tree of that name in another tenant' umbrella tree qa-observe

# A merged tree: the row it was created with names its sources, a merge
# is a pair of rows of its own, and the trees that merge a tree are read
# from the rows of the tenant alone.
merged='{"endpoint": "'$registry/acme/trees/qa-all'", "accepts": [], "merge_from": ["qa-net", "qa-observe"]'
run 'a merged tree created' acme step qa-all tree.create.done '' "$merged$(published 1 0 20)}"
run 'a merge begun' acme step qa-all tree.merge '' "{\"parent\": \"$(digest 20)\"}"
run 'while it is' acme tree qa-all
run 'merged' acme step qa-all tree.merge.done '' "{\"parent\": \"$(digest 20)\"$(published 2 3 21)}"
run 'the merged tree' acme tree qa-all
run 'a merge that fails' acme step qa-all tree.merge.failed '' "{\"parent\": \"$(digest 21)\"}"
run 'the merged tree after it' acme tree qa-all
run 'the trees that merge a tree' acme merged qa-observe
run 'those of another tenant' umbrella merged qa-observe
run 'those that merge the merged tree' acme merged qa-all

# A row about a tree put past the service, with a value that is none.
# shellcheck disable=SC2086 # a command with its options, to be split
$CLICKHOUSE_CLIENT --query "INSERT INTO shirudo.upatch_changes
	(tenant, operator, action, tree_id, upatch, value)
	VALUES ('umbrella', 'by hand', 'upatch.add.done', 'fleet', 'xfs-fix', '{\"version\": \"1.0.0\"}')" </dev/null
run 'a tree with a row the service did not write' umbrella tree fleet

run 'no argument' "$store"
run 'a record that is not one' acme put xfs-fix '{"schema": "shirudo.upatch.record/1"}'
run 'a value that is not one' acme step qa-observe upatch.add xfs-fix '{"version": "1.0.0"}'

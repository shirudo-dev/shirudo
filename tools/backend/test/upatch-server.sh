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
# answer. The crate's test program upatch-server-store does what the
# service does once it has checked a call, over ClickHouse's HTTP
# interface.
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

run 'no argument' "$store"
run 'a record that is not one' acme put xfs-fix '{"schema": "shirudo.upatch.record/1"}'

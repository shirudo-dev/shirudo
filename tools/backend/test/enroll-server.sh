#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# enroll-server: the enrollment service enrolls a binding as
# jobs/enroll-put does. A key the backend has seen is enrolled and
# names its node, and so is one it has not; the same binding again
# changes nothing; a binding of an enrolled key to another node,
# another endorsement key or another tenant is refused as rebound; a
# rename after the enrollment wins over the name the service gave. A new binding leaves
# its whole record and a rebound one a refused record. The crate's
# test program enroll-server-binding does what the service does once it
# has verified an answer, over ClickHouse's HTTP interface.
#
#   ENROLL_SERVER_BINDING  that program. Default: the one cargo built
#                          in enroll-server/target/debug.

set -eu

test=$(cd "$(dirname "$0")" && pwd)
bind=${ENROLL_SERVER_BINDING:-$test/../enroll-server/target/debug/enroll-server-binding}

[ -x "$bind" ] || {
	echo 'enroll-server-binding is not built; run cargo build in tools/backend/enroll-server'
	exit 77
}
[ -n "${CLICKHOUSE_URL:-}" ] || {
	echo 'CLICKHOUSE_URL does not name the HTTP interface'
	exit 77
}

a=000b$(printf '%064d' 0 | tr 0 a)
b=000b$(printf '%064d' 0 | tr 0 b)
e=000b$(printf '%064d' 0 | tr 0 e)
f=000b$(printf '%064d' 0 | tr 0 f)

# run <what> <command>...: run a command, then name its status.
run()
{
	what=$1
	shift
	status=0
	"$@" 2>&1 || status=$?
	printf '%s: status %d\n' "$what" "$status"
}

run 'seen key' "$bind" "$a" "$e" edge-01 inventory:dc1 acme
run 'unseen key' "$bind" "$b" "$f" edge-02 inventory:dc1 acme
run 'again' "$bind" "$a" "$e" edge-01 inventory:dc1 acme
# The source is not part of a binding, as in jobs/enroll-put.
run 'again from another source' "$bind" "$a" "$e" edge-01 inventory:dc2 acme
run 'another node' "$bind" "$a" "$e" edge-09 inventory:dc1 acme
run 'another endorsement key' "$bind" "$a" "$f" edge-01 inventory:dc1 acme
run 'another tenant' "$bind" "$a" "$e" edge-01 inventory:dc1 other

# shellcheck disable=SC2086 # a command with its options, to be split
$CLICKHOUSE_CLIENT --query "INSERT INTO shirudo.nodes (ak_name, node_id)
	SELECT '$b', argMinState('core-01', toDateTime64(0, 3))"
run 'again after a rename' "$bind" "$b" "$f" edge-02 inventory:dc1 acme

run 'no argument' "$bind"

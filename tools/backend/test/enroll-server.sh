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
# its whole record and a rebound one a refused record. A token no
# policy names has a tenant only while shirudo.tenant_tokens holds it as
# an operator's and not retired: not once its newest row is removed,
# again once a newer row puts it back, and never for a row tenants-put
# loaded or a digest the table lacks. The crate's
# test program enroll-server-binding does what the service does once it
# has verified an answer, and what it does to find such a token's
# tenant, over ClickHouse's HTTP interface.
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

# The tokens of shirudo.tenant_tokens, by digest: 1 made for an
# operator of acme, 2 made and then retired, 3 retired and put back,
# 4 loaded from a policy.
digest()
{
	printf '%064d' 0 | tr 0 "$1"
}

# shellcheck disable=SC2086 # a command with its options, to be split
$CLICKHOUSE_CLIENT --query "INSERT INTO shirudo.tenant_tokens
	(token_sha256, tenant, removed, source, put_by, put_at) VALUES
	('$(digest 1)', 'acme', 0, 'operator', 'alice', '2026-11-01 10:00:00.000'),
	('$(digest 2)', 'acme', 0, 'operator', 'alice', '2026-11-01 10:00:00.000'),
	('$(digest 2)', 'acme', 1, 'operator', 'alice', '2026-11-01 10:00:00.001'),
	('$(digest 3)', 'umbrella', 1, 'operator', 'bob', '2026-11-01 10:00:00.001'),
	('$(digest 3)', 'umbrella', 0, 'operator', 'bob', '2026-11-01 10:00:00.002'),
	('$(digest 3)', 'umbrella', 0, 'operator', 'bob', '2026-11-01 10:00:00.000'),
	('$(digest 4)', 'acme', 0, 'policy', '', '2026-11-01 10:00:00.000')"
run 'a token made for an operator' "$bind" token-tenant "$(digest 1)"
run 'one its operator retired' "$bind" token-tenant "$(digest 2)"
run 'one retired and put back' "$bind" token-tenant "$(digest 3)"
run 'a token of the policy' "$bind" token-tenant "$(digest 4)"
run 'a token nobody has' "$bind" token-tenant "$(digest 5)"
run "a digest with a quote" "$bind" token-tenant "' OR 1 = 1 --"

run 'no argument' "$bind"

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9126 -- two nodes that joined one tree through different snapshots
# hold different roots for good with the same upatches loaded, and check
# 7 of the backend takes them for peers once the window has passed both
# joins. Node B takes the edge node's config, so that both are role=edge
# with one config_root. The operator appends in segments of 2: xfs-fix
# 1.0.0, net-guard, the delete of xfs-fix 1.0.0. The edge node joins
# through the snapshot at seq 2, which holds xfs-fix 1.0.0 and net-guard,
# and applies the delete. xfs-fix 1.1.0 and the delete of net-guard
# follow, and node B joins through the snapshot at seq 4, which holds
# net-guard and xfs-fix 1.1.0 and leaves out the add and the delete of
# xfs-fix 1.0.0. Each node's window starts with the operations of its
# snapshot, so the backend puts them in groups of their own. Seven adds
# and deletes of net-guard more take the window of both past their
# joins: base_seq is 5 for both,
# their base_root differs, their mask and set do not, and check 7 passes
# both, two in a group, as it holds the root only against the nodes that
# joined at the same seq.
#
# end2end/host.sh runs it on the host after t9125, against a sixth fresh
# pair of an edge node and node B, a registry that holds no tree and the
# keepalive backend.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
FIX=$PWD/fixtures/pipeline
S=$REPO/shirudo
CHECKS=$PWD/end2end/pipeline_checks.py
REGISTRY=${REGISTRY:-127.0.0.1:15443}
STACK_NAME=${STACK_NAME:-shirudo-end2end}
REPOSITORY=shirudo/pipeline-tree
TREE=oci://$REGISTRY/$REPOSITORY
TREE_ID=join-classes
RUNTIME=/usr/local/bin/shirudo-runtime
STATE=/var/lib/shirudo/bpm/upatch-tree
CLICKHOUSE_CLIENT="docker exec -i $STACK_NAME-backend-clickhouse clickhouse-client"
export CLICKHOUSE_CLIENT
# KEEPALIVE_WINDOW_OPS of the test VM bundle's target.
WINDOW=7

[ -n "${END2END_BACKEND-}" ] && [ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it after t9125, with a keepalive backend"
BACKEND=$END2END_BACKEND
KEYS=$END2END_KEYS
command -v docker >/dev/null 2>&1 || test_skip_all "no docker"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry and collector CA in $E2E"
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 && node_wait b 0 ||
	test_skip_all "the fresh edge node and node B are not up"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

# Append the package $1, a path under $W/pkg without .bee, to the tree in
# segments of 2 operations, as an add or with $2 as --op.
append() {
	"$S" bpm tree append "$W/pkg/$1.bee" "$TREE" --keys-dir "$KEYS" \
		--tree-id "$TREE_ID" --segment-ops 2 ${2:+--op "$2"} >&2
}

walk() {
	"$S" bpm tree show "$TREE" --cert "$KEYS/cert.der" --walk >"$W/walk"
}

ingest() {
	"$BACKEND/jobs/tree-ingest" --shirudo "$S" --cert "$KEYS/cert.der" \
		"$TREE" >&2
}

# Sync node $1 and check it at seq $2, joined at seq $3, with the window
# of its keepalive from seq $4.
synced() {
	unit_ok "$1" shirudo-bpm-tree-sync.service &&
	node_view "$1" &&
	test "$(view "$1" last_seq) $(view "$1" head_seq)" = "$2 $2" &&
	test "$(view "$1" join_seq) $(view "$1" base_seq)" = "$3 $4" &&
	python3 "$CHECKS" expect "$W/view-$1" "$W/walk" role=edge >/dev/null
}

# What node $1 has loaded, one "<name> <payload>" a line.
loaded() {
	on "$1" "$RUNTIME upatch list --json" >"$W/upatches-$1" &&
	python3 "$CHECKS" loaded "$W/upatches-$1"
}

# Send a keepalive from each node, wait for the backend to hold $1
# records in all and refresh the node's status from them.
report() {
	unit_ok edge shirudo-keepalive.service &&
	unit_ok b shirudo-keepalive.service &&
	ch_wait "SELECT count() FROM shirudo.keepalive FINAL" "$1" &&
	test "$(ch "SELECT count() FROM shirudo.rejected")" = 0 &&
	refresh node_ops_mv history_contradictions_mv node_status_mv
}

# Both nodes are healthy, and line 7 of the log of each reads $1.
peers_are() {
	printf "%s\thealthy\t0\n" "$(ak b)" "$(ak edge)" | sort >"$W/status" &&
	status_cmp "$W/status" &&
	for n in edge b; do
		status_log "$n" >"$W/log-$n" &&
		grep -qx "7 peers: $1" "$W/log-$n" || {
			sed "s/^/$n: /" "$W/log-$n" >&2
			exit 1
		}
	done
}

test_expect_success 'both nodes have followed no tree, and the registry holds none' '
	for n in edge b; do
		on "$n" "[ ! -e $STATE/state.json ]" || exit 1
	done &&
	test "$(manifest_status "$REPOSITORY/manifests/stable")" = 404
'

test_expect_success 'the backend starts empty, with the window lowered to 7' '
	ch "DROP DATABASE IF EXISTS shirudo SYNC" &&
	ch "DROP DATABASE IF EXISTS otel SYNC" &&
	stack_backend_schema "$BACKEND" &&
	ch "INSERT INTO shirudo.settings (stale_seconds, stuck_seconds, window)
		VALUES (600, 3600, $WINDOW)" &&
	version=$(on edge "$RUNTIME version --version-id") &&
	test "$version" = "$(on b "$RUNTIME version --version-id")" &&
	ch "INSERT INTO shirudo.expected_builds (version_id, note)
		VALUES ('\''$version'\'', '\''t9126'\'')"
'

test_expect_success 'node B takes the config of the edge node, role=edge' '
	on b "$RUNTIME image update /var/lib/shirudo/images/config-edge" &&
	test "$(on b cat /run/shirudo/config/etc/shirudo/node.labels)" = role=edge &&
	on edge "$RUNTIME status --keepalive" >"$W/keepalive-edge" &&
	on b "$RUNTIME status --keepalive" >"$W/keepalive-b" &&
	test "$(python3 -c "import json, sys
print(json.load(open(sys.argv[1]))[\"config_root\"])" "$W/keepalive-edge")" = \
		"$(python3 -c "import json, sys
print(json.load(open(sys.argv[1]))[\"config_root\"])" "$W/keepalive-b")"
'

test_expect_success 'both nodes trust the CA and reach the registry' '
	node_reach edge &&
	node_reach b
'

test_expect_success 'the operator builds xfs-fix 1.0.0 and 1.1.0, and net-guard 1.0.0' '
	packages_build 1.0.0/xfs-fix 1.1.0/xfs-fix 1.0.0/net-guard
'

# The third append seals seq 1 and 2, and the open segment names the
# snapshot at seq 2: xfs-fix 1.0.0 and net-guard.
test_expect_success 'the edge node joins through the snapshot at seq 2 and applies the delete at seq 3' '
	append 1.0.0/xfs-fix-1.0.0 &&
	append 1.0.0/net-guard-1.0.0 &&
	append 1.0.0/xfs-fix-1.0.0 delete &&
	walk &&
	synced edge 3 2 0 &&
	printf "net-guard %s\n" "$(cat "$W/payload-net-guard-1.0.0")" >"$W/loaded" &&
	loaded edge | diff -u "$W/loaded" - >&2
'

# The fifth append seals seq 3 and 4, and the open segment names the
# snapshot at seq 4: net-guard and xfs-fix 1.1.0, without the add and
# the delete of xfs-fix 1.0.0.
test_expect_success 'node B joins through the snapshot at seq 4, and both load the same set' '
	append 1.1.0/xfs-fix-1.1.0 &&
	append 1.0.0/net-guard-1.0.0 delete &&
	walk &&
	synced b 5 4 0 &&
	synced edge 5 2 0 &&
	printf "xfs-fix %s\n" "$(cat "$W/payload-xfs-fix-1.1.0")" >"$W/loaded" &&
	loaded edge | diff -u "$W/loaded" - >&2 &&
	loaded b | diff -u "$W/loaded" - >&2 &&
	test "$(view edge projection_root)" != "$(view b projection_root)"
'

test_expect_success 'with their windows in their snapshots, each node is in a group of its own' '
	ingest &&
	report 2 &&
	ak_record edge &&
	ak_record b &&
	test "$(ch "SELECT join_seq FROM shirudo.latest
		WHERE ak_name = '\''$(ak edge)'\''")" = 2 &&
	test "$(ch "SELECT join_seq FROM shirudo.latest
		WHERE ak_name = '\''$(ak b)'\''")" = 4 &&
	peers_are "no peers, 1 in group"
'

# A running node of the test VM walks 4 operations at most, so both
# sync at seq 9 on the way to 12. From seq 12 the window of 7 starts at
# seq 5, past both joins.
test_expect_success 'past both joins, the nodes are peers with different roots and pass check 7' '
	append 1.0.0/net-guard-1.0.0 &&
	append 1.0.0/net-guard-1.0.0 delete &&
	append 1.0.0/net-guard-1.0.0 &&
	append 1.0.0/net-guard-1.0.0 delete &&
	walk &&
	synced edge 9 2 2 &&
	synced b 9 4 0 &&
	append 1.0.0/net-guard-1.0.0 &&
	append 1.0.0/net-guard-1.0.0 delete &&
	append 1.0.0/net-guard-1.0.0 &&
	walk &&
	synced edge 12 2 5 &&
	synced b 12 4 5 &&
	test "$(view edge base_root)" != "$(view b base_root)" &&
	test "$(view edge mask)" = "$(view b mask)" &&
	loaded edge >"$W/loaded-edge" &&
	loaded b | diff -u "$W/loaded-edge" - >&2 &&
	ingest &&
	report 4 &&
	latest_cmp edge &&
	latest_cmp b &&
	peers_are "pass, 2 in group"
'

test_done

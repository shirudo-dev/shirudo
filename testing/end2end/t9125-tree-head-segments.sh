#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9125 -- a tree whose tag names a head without operations, from its
# first generation to its third segment, and two nodes that reach its end,
# one by a walk back and one through its snapshot. bpm tree create writes
# generation 1 without operations, and eight appends in segments of 4 add
# ten operations for every node: xfs-fix and net-guard, the delete of
# xfs-fix, xfs-fix 1.1.0, dns-guard and tcp-guard, the delete of
# net-guard, net-guard 1.1.0, the delete of dns-guard and dns-guard again.
# Each append writes the next generation of the open segment without a
# signature, then the signed head the tag names, which names no snapshot.
# segment-1 is generation 6, segment-2 generation 12, the open segment
# generation 16 and the head generation 17. A snapshot is written only
# when a segment starts: the open segment names the one at seq 8, which
# holds seq 4, 5, 6 and 8, the operations in effect there. Node B records generation 1 at seq 0 and syncs at seq
# 2, 4 and 6, each time walking back to the open segment alone. After seq
# 10 it walks back through the open segment and segment-2 by digest and
# applies seq 7 to 10, the 4 operations a running node of the test VM
# walks at most, with the artifact of seq 10 from its cache. The edge
# node, which has followed no tree, walks back from the head to the open
# segment, joins at seq 8 through the snapshot it names and applies seq 9
# and 10. A sync of either after that fetches the tag alone.
#
# end2end/host.sh runs it on the host after t9124, against a fifth fresh
# pair of an edge node and node B and a registry that holds no tree.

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
TREE_ID=edge-fixes
RUNTIME=/usr/local/bin/shirudo-runtime
STATE=/var/lib/shirudo/bpm/upatch-tree

[ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it after t9124, on a fresh edge node and node B"
KEYS=$END2END_KEYS
command -v docker >/dev/null 2>&1 || test_skip_all "no docker"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$E2E/ca.pem" ] || test_skip_all "no registry CA in $E2E"
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the fresh edge node is not up"
node_wait b 0 || test_skip_all "the fresh node B is not up"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

# Build the package $1 at version $2 under $W/pkg/$2, of the upatches
# ${3...} for every node, and write the payload_sha256 of each to
# $W/payload-<upatch>-$2. xfs-fix is the pipeline fixture of that name and
# any other upatch the net-guard one, each program named for its upatch
# and version, so that no two payloads are the same.
package() {
	name=$1 version=$2 &&
	shift 2 &&
	dir=$W/pkg/$version/$name &&
	mkdir -p "$dir" &&
	ln -s "$REPO/vendor" "$dir/vendor" &&
	ln -s "$REPO/bpf" "$dir/bpf" &&
	printf '[package]\nname = "%s"\n' "$name" >"$dir/Beefile" &&
	for upatch in "$@"; do
		fixture=net-guard
		[ "$upatch" != xfs-fix ] || fixture=xfs-fix
		program=$(echo "${upatch}_$version" | tr .- __) &&
		sed "s/BPF_PROG([a-z_]*)/BPF_PROG($program)/" \
			"$FIX/$fixture/$fixture.bpf.c" >"$dir/$upatch.bpf.c" &&
		printf '\n[[upatches]]\nsource = "%s.bpf.c"\n\n[upatches.tree]\nid = "%s"\n' \
			"$upatch" "$upatch" >>"$dir/Beefile" || return 1
	done &&
	(cd "$W/pkg/$version" && "$S" bpm build "$name" --version "$version" \
		--keys-dir "$KEYS") >&2 &&
	tar -xzf "$W/pkg/$version/$name-$version.bee" -C "$W/pkg/$version" &&
	for upatch in "$@"; do
		"$S" upatch info --json \
			"$W/pkg/$version/$name-$version/upatches/$upatch.upatch" |
			python3 -c 'import json, sys; print(json.load(sys.stdin)["payload_sha256"])' \
			>"$W/payload-$upatch-$version" || return 1
	done
}

# Append the package $1 at version $2 to the tree in segments of 4, with
# the options ${3...} of bpm tree append.
append() {
	name=$1 version=$2 &&
	shift 2 &&
	"$S" bpm tree append "$W/pkg/$version/$name-$version.bee" "$TREE" \
		--keys-dir "$KEYS" --tree-id "$TREE_ID" --segment-ops 4 "$@" >&2
}

# Write the walk back from the tag to $W/walk and its publications to
# $W/segments, and check them against ${1...}, one "<base> <head>
# <generation>" each, oldest first: every segment holds its document
# alone and the head, the last, is signed, the tags segment-<k> name the
# sealed segments, all but the open one, and no tag names another.
layout() {
	"$S" bpm tree show "$TREE" --cert "$KEYS/cert.der" --walk >"$W/walk" &&
	python3 "$CHECKS" segments "$W/walk" >"$W/segments" &&
	printf '%s\n' "$@" >"$W/layout" &&
	cut -f 1-3 "$W/segments" | tr '\t' ' ' | diff -u "$W/layout" - >&2 &&
	python3 "$CHECKS" signed "$REGISTRY" "$E2E/ca.pem" "$REPOSITORY" \
		"$W/walk" >"$W/signed" &&
	{ sed '$d; s/.*/unsigned/' "$W/layout" && echo signed; } |
		diff -u - "$W/signed" >&2 &&
	sealed=$(($# - 2)) &&
	{
		[ "$sealed" -eq 0 ] ||
			python3 "$CHECKS" tags "$REGISTRY" "$E2E/ca.pem" \
				"$REPOSITORY" "$sealed"
	} >"$W/tags" &&
	head -n "$sealed" "$W/segments" | cut -f 4 | diff -u - "$W/tags" >&2 &&
	test "$(manifest_status "$REPOSITORY/manifests/segment-$((sealed + 1))")" = 404
}

# The seq of each operation the snapshot the head names holds.
held() {
	python3 "$CHECKS" held "$REGISTRY" "$E2E/ca.pem" "$REPOSITORY" "$W/walk"
}

# Sync node $1 in step $2 and print the manifests it fetched from the
# tree's repository, sorted; $W/requests-$1 holds all it asked of that
# repository. Marks in the registry's access log bound the sync.
sync_node() {
	registry_mark "$2-$1" &&
	unit_ok "$1" shirudo-bpm-tree-sync.service &&
	registry_mark "$2-$1-done" &&
	requests "$2-$1" "$2-$1-done" "$REPOSITORY" >"$W/requests-$1" &&
	sed -n 's|^GET manifests/||p' "$W/requests-$1" | LC_ALL=C sort -u
}

# Print, sorted, what a sync fetches that reads the tag, then the
# publications of the walk of the generations $1, a list like ",8," or
# "," for none, and the artifacts of the operations of seq ${2...}.
fetches() {
	generations=$1 &&
	shift &&
	{
		echo stable &&
		awk -F '\t' -v g="$generations" \
			'index(g, "," $3 ",") { print "sha256:" $4 }' "$W/segments" &&
		python3 "$CHECKS" artifacts "$W/walk" "$@" | sed 's/^/sha256:/'
	} | LC_ALL=C sort -u
}

# Check node $1 at seq $2 and generation $3 of the walk, joined at seq $4:
# its records against the published operations, the seq of its tree_op
# events $5 and its loaded upatches ${6...}, each <upatch>-<version>.
node_check() {
	node=$1 seq=$2 generation=$3 join=$4 events=$5 &&
	shift 5 &&
	for upatch in "$@"; do
		echo "${upatch%-*} $(cat "$W/payload-$upatch")"
	done | LC_ALL=C sort >"$W/loaded-$node.expected" &&
	node_view "$node" &&
	test "$(view "$node" last_seq) $(view "$node" head_seq)" = "$seq $seq" &&
	test "$(view "$node" generation) $(view "$node" join_seq)" = \
		"$generation $join" &&
	on "$node" "[ ! -e $STATE/pending.json ]" &&
	python3 "$CHECKS" expect "$W/view-$node" "$W/walk" >/dev/null &&
	on "$node" "$RUNTIME attest --nonce=$(openssl rand -hex 16)" \
		>"$W/evidence-$node" &&
	test "$(python3 "$CHECKS" tree-events "$W/evidence-$node")" = "$events" &&
	on "$node" "$RUNTIME upatch list --json" >"$W/upatches-$node" &&
	python3 "$CHECKS" loaded "$W/upatches-$node" |
		diff -u "$W/loaded-$node.expected" - >&2
}

test_expect_success 'both nodes have followed no tree, and the registry holds none' '
	for node in edge b; do
		on "$node" "[ ! -e $STATE/state.json ] && [ ! -e $STATE/outcomes ]" &&
		on "$node" "$RUNTIME upatch list --json" >"$W/upatches-$node" &&
		test -z "$(python3 "$CHECKS" loaded "$W/upatches-$node")" || exit 1
	done &&
	test "$(manifest_status "$REPOSITORY/manifests/stable")" = 404
'

test_expect_success 'both nodes trust the CA and reach the registry' '
	node_reach edge &&
	node_reach b
'

test_expect_success 'the operator builds fixes 1.0.0 and 1.1.0 and extras 1.0.0' '
	package fixes 1.0.0 xfs-fix net-guard &&
	package fixes 1.1.0 xfs-fix net-guard &&
	package extras 1.0.0 dns-guard tcp-guard &&
	test "$(cat "$W"/payload-* | sort -u | wc -l)" = 6
'

test_expect_success 'tree create publishes generation 1 without operations; node B records it and loads nothing' '
	"$S" bpm tree create "$TREE" --tree-id "$TREE_ID" --keys-dir "$KEYS" >&2 &&
	"$S" bpm tree show "$TREE" --cert "$KEYS/cert.der" >"$W/walk" &&
	python3 - "$W/walk" "$TREE_ID" <<-\PY &&
	import json, sys
	shown = json.load(open(sys.argv[1], encoding="utf-8"))
	assert shown["document"] == {
	    "schema": 1, "tree_id": sys.argv[2], "generation": 1,
	    "base": {"seq": 0}, "operations": [], "head": {"seq": 0}}, shown
	PY
	test "$(python3 "$CHECKS" signed "$REGISTRY" "$E2E/ca.pem" "$REPOSITORY" \
		"$W/walk")" = signed &&
	test "$(sync_node b create)" = stable &&
	on b cat "$STATE/state.json" >"$W/state.json-b" &&
	python3 - "$W/state.json-b" <<-\PY &&
	import json, sys
	state = json.load(open(sys.argv[1], encoding="utf-8"))
	assert (state["generation"], state["last_seq"], state["head_seq"]) == (1, 0, 0), state
	PY
	on b "$RUNTIME upatch list --json" >"$W/upatches-b" &&
	test -z "$(python3 "$CHECKS" loaded "$W/upatches-b")"
'

test_expect_success 'append 1 writes segment generation 2 and head generation 3; node B walks back to it' '
	append fixes 1.0.0 &&
	layout "0 2 2" "2 2 3" &&
	! grep -q "\"snapshot\"" "$W/walk" &&
	sync_node b append-1 >"$W/fetched" &&
	fetches ,2, 1 2 | diff -u - "$W/fetched" >&2 &&
	node_check b 2 3 0 "1 2" xfs-fix-1.0.0 net-guard-1.0.0
'

test_expect_success 'appends 2 and 3 fill segment generation 6; node B walks back to it' '
	append fixes 1.0.0 --entry xfs-fix --op delete &&
	append fixes 1.1.0 --entry xfs-fix &&
	layout "0 4 6" "4 4 7" &&
	! grep -q "\"snapshot\"" "$W/walk" &&
	sync_node b append-3 >"$W/fetched" &&
	fetches ,6, 3 4 | diff -u - "$W/fetched" >&2 &&
	node_check b 4 7 0 "1 2 3 4" net-guard-1.0.0 xfs-fix-1.1.0
'

test_expect_success 'append 4 seals generation 6 as segment-1; node B fetches the open segment alone' '
	append extras 1.0.0 &&
	layout "0 4 6" "4 6 8" "6 6 9" &&
	test "$(held)" = "2 4" &&
	sync_node b append-4 >"$W/fetched" &&
	fetches ,8, 5 6 | diff -u - "$W/fetched" >&2 &&
	! grep -q "segment-" "$W/requests-b" &&
	node_check b 6 9 0 "1 2 3 4 5 6" dns-guard-1.0.0 net-guard-1.0.0 \
		tcp-guard-1.0.0 xfs-fix-1.1.0
'

test_expect_success 'appends 5 to 8 seal generation 12 as segment-2 and leave head generation 17' '
	append fixes 1.0.0 --entry net-guard --op delete &&
	append fixes 1.1.0 --entry net-guard &&
	append extras 1.0.0 --entry dns-guard --op delete &&
	append extras 1.0.0 --entry dns-guard &&
	layout "0 4 6" "4 8 12" "8 10 16" "10 10 17" &&
	test "$(held)" = "4 5 6 8"
'

# The head names no snapshot, so the edge node fetches the open segment
# by the digest the head names and joins through the snapshot at its
# base, seq 8. It loads seq 4, 5, 6 and 8 from there and applies seq 9
# and 10, the add of dns-guard from the artifact of seq 5, which its
# cache holds since the join.
test_expect_success 'the edge node joins through the snapshot of the open segment at seq 8 and applies seq 9 and 10' '
	sync_node edge append-8 >"$W/fetched" &&
	{
		python3 "$CHECKS" snapshot "$W/walk" | sed "s/^/sha256:/" &&
		fetches ,16, 4 5 6 8 9
	} | LC_ALL=C sort -u | diff -u - "$W/fetched" >&2 &&
	! grep -q "segment-" "$W/requests-edge" &&
	node_check edge 10 17 8 "4 5 6 8 9 10" dns-guard-1.0.0 \
		net-guard-1.1.0 tcp-guard-1.0.0 xfs-fix-1.1.0
'

# From seq 6 the head is 4 operations ahead, the limit of a running node
# of the test VM. Node B fetches the open segment and segment-2 by the
# digest the head and the open segment name, neither of which is signed,
# and stops at segment-2, which holds seq 6. Seq 10 adds dns-guard from
# the artifact seq 5 added it from, which node B's cache holds, so it
# fetches the artifacts of seq 7 to 9 alone.
test_expect_success 'node B walks back through two segments from seq 6 and applies seq 7 to 10' '
	sync_node b append-8 >"$W/fetched" &&
	test "$(python3 "$CHECKS" artifacts "$W/walk" 10)" = \
		"$(python3 "$CHECKS" artifacts "$W/walk" 5)" &&
	fetches ,12,16, 7 8 9 | diff -u - "$W/fetched" >&2 &&
	! grep -q "segment-" "$W/requests-b" &&
	node_check b 10 17 0 "1 2 3 4 5 6 7 8 9 10" dns-guard-1.0.0 \
		net-guard-1.1.0 tcp-guard-1.0.0 xfs-fix-1.1.0 &&
	test "$(view edge history_root)" = "$(view b history_root)"
'

test_expect_success 'a sync at seq 10 fetches the tag alone' '
	test "$(sync_node edge again)" = stable &&
	test "$(sync_node b again)" = stable &&
	node_check edge 10 17 8 "4 5 6 8 9 10" dns-guard-1.0.0 \
		net-guard-1.1.0 tcp-guard-1.0.0 xfs-fix-1.1.0 &&
	node_check b 10 17 0 "1 2 3 4 5 6 7 8 9 10" dns-guard-1.0.0 \
		net-guard-1.1.0 tcp-guard-1.0.0 xfs-fix-1.1.0
'

test_done

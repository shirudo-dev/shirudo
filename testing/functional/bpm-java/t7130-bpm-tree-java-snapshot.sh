#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7130 -- a node joins a tree of Java upatches through a snapshot. The
# node leaves java-ops, where t7129 left it, for java-seg at the head the
# fourth append left: its segment holds seq 3 and 4 and names the
# snapshot at seq 2, which holds java-agent and one shield. The sync
# applies the snapshot and then the segment, and asks a JVM that started
# without the agent once after each: it takes the agent and the shield of
# the snapshot, then the two shields of the segment.
#
# t7129 left the node stuck on java-ops, at an add whose artifact the
# registry no longer serves. The leave unloads every Java upatch java-ops
# loaded, java-agent last, each with the reason tree_leave, and asks the
# JVMs once, before java-agent goes.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"

WORK=$(mktemp -d)
. ./functional/bpm-java/java-tree-lib.sh
JVM=

for fixture in "$SOURCE/port" "$SOURCE/shirudo/java-seg/manifests/g4" \
	"$SHIRUDO_TEST_FIXTURES_DIR/idle-shield.jar" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-java-seg.img" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing fixture: $fixture"
done
[ "$(tree_state_field tree_id)" = shirudo-test-java-ops ] &&
	[ "$(tree_state_field last_seq)" = 13 ] ||
	test_skip_all "tree state is not where t7129 leaves it"

cleanup() {
	java_tree_cleanup
	rm -rf "$WORK"
}
trap cleanup EXIT

# The Java upatches the eventlog says a leave unloaded from line $1 on,
# in order.
leave_unloads_from() {
	python3 - /var/lib/shirudo/eventlog "$1" <<-'PY'
	import json, sys
	lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
	for line in lines[int(sys.argv[2]):]:
	    r = json.loads(line)
	    if r["type"] == "java_unload" and r.get("reason") == "tree_leave":
	        print(r["upatch"]["name"])
	PY
}

java_registry_start || test_skip_all "the registry did not start"
idle_jvm JVM
# What java-ops loaded, and where the eventlog stands, before the leave.
wc -l </var/lib/shirudo/eventlog >"$WORK/before"
for f in /var/lib/shirudo/upatches/java-agent.upatch \
	/var/lib/shirudo/upatches/shirudo-test-jops-*.upatch; do
	[ ! -e "$f" ] || basename "$f" .upatch
done | sort >"$WORK/ops-loaded"

test_expect_success 'the node leaves java-ops and joins java-seg through the snapshot at seq 2' '
	eventually catches_quit "$JVM" &&
	tree_configure java-seg >/dev/null &&
	serve java-seg 4 &&
	sync_as join &&
	[ "$(tree_state_field tree_id)" = shirudo-test-java-seg ] &&
	[ "$(tree_state_field last_seq)" = 4 ] &&
	[ "$(tree_state_field join_seq)" = 2 ] &&
	! archived shirudo-test-jops-1 &&
	for n in 1 2 3; do
		indexed "shirudo-test-jseg-$n" || return 1
	done ||
	{ cat "$WORK/join.err" >&2; false; }
'

test_expect_success 'the leave of the stuck java-ops unloaded its Java upatches, java-agent last, after one ask' '
	grep -qx java-agent "$WORK/ops-loaded" &&
	leave_unloads_from "$(cat "$WORK/before")" >"$WORK/left" &&
	sort "$WORK/left" | diff -u "$WORK/ops-loaded" - &&
	[ "$(tail -n 1 "$WORK/left")" = java-agent ] &&
	[ "$(grep -cE "^upatch tree leave: [0-9]+ Java upatch(es)?: " "$WORK/join.err")" = 1 ] &&
	grep -qE "^upatch tree leave: $(($(wc -l <"$WORK/ops-loaded") - 1)) Java upatch(es)?: " \
		"$WORK/join.err" ||
	{ cat "$WORK/join.err" >&2; false; }
'

test_expect_success 'the sync asked the JVM once for the snapshot and once for the segment' '
	[ "$(passes join)" = 2 ] &&
	[ "$(grep -c "^upatch tree sync: 2 Java upatches: " "$WORK/join.err")" = 2 ] &&
	no_op_asks join
'

test_expect_success 'the JVM took the agent and the three shields' '
	eventually jvm_said JVM 011 installed &&
	eventually jvm_said JVM 012 installed &&
	eventually jvm_said JVM 013 installed
'

test_done

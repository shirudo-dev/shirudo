#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7132 -- a node leaves a tree of Java upatches it walked through
# segments and joins it again through a snapshot, with a JVM running that
# started with the agent. The node leaves java-seg at seq 10 for
# java-empty: the leave unloads java-agent and every shield of the tree,
# each measured with the reason tree_leave. Back on java-seg at the same
# head, the node joins through the snapshot at seq 8 and applies the
# segment of seq 9 and 10 after it, and asks the JVM once after each:
# the shield the snapshot holds and the segment deletes is installed and
# taken out again. After t7131, on java-seg at seq 10.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"

WORK=$(mktemp -d)
. ./functional/bpm-java/java-tree-lib.sh
JVM=
SHIELDS="java-agent shirudo-test-jseg-1 shirudo-test-jseg-3 shirudo-test-jseg-6"

for fixture in "$SOURCE/port" "$SOURCE/shirudo/java-seg/manifests/g10" \
	"$SOURCE/shirudo/java-empty/manifests/g1" \
	"$SHIRUDO_TEST_FIXTURES_DIR/idle-shield.jar" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-java-seg.img" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-java-empty.img" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing fixture: $fixture"
done
[ "$(tree_state_field tree_id)" = shirudo-test-java-seg ] &&
	[ "$(tree_state_field last_seq)" = 10 ] ||
	test_skip_all "tree state is not where t7131 leaves it"

cleanup() {
	java_tree_cleanup
	rm -rf "$WORK"
}
trap cleanup EXIT

# The eventlog's Java unloads from line $1 on, the upatch and why, sorted.
java_unloads_from() {
	python3 - /var/lib/shirudo/eventlog "$1" <<-'PY' | sort
	import json, sys
	lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
	for line in lines[int(sys.argv[2]):]:
	    r = json.loads(line)
	    if r["type"] == "java_unload":
	        print(r["upatch"]["name"], r.get("reason", "-"))
	PY
}

# The lines of JVM <var> about shield 015, in order.
said_015() {
	grep -E "^idle shield many-015 " "$WORK/$1.log" | cut -d" " -f4 | tr "\n" " "
}

java_registry_start || test_skip_all "the registry did not start"
agent_jvm JVM

test_expect_success 'the node leaves java-seg and unloads every Java upatch of it' '
	eventually catches_quit "$JVM" &&
	eventually jvm_said JVM 016 installed &&
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	tree_configure java-empty >/dev/null &&
	serve java-empty 1 &&
	sync_as leave &&
	[ "$(tree_state_field tree_id)" = shirudo-test-java-empty ] &&
	java_unloads_from "$before" >"$WORK/unloads" &&
	printf "%s tree_leave\n" $SHIELDS | sort | diff -u - "$WORK/unloads" &&
	[ ! -e "$INDEX" ] &&
	for name in $SHIELDS; do
		! archived "$name" || return 1
	done ||
	{ cat "$WORK/leave.err" >&2; false; }
'

test_expect_success 'it joins java-seg again through the snapshot at seq 8' '
	tree_configure java-seg >/dev/null &&
	serve java-seg 10 &&
	sync_as rejoin &&
	[ "$(tree_state_field tree_id)" = shirudo-test-java-seg ] &&
	[ "$(tree_state_field last_seq)" = 10 ] &&
	[ "$(tree_state_field join_seq)" = 8 ] &&
	for name in $SHIELDS; do
		archived "$name" || return 1
	done &&
	! archived shirudo-test-jseg-5 ||
	{ cat "$WORK/rejoin.err" >&2; false; }
'

test_expect_success 'the join asked the JVM once for the snapshot and once for the segment' '
	[ "$(passes rejoin)" = 2 ] &&
	grep -q "^upatch tree sync: 4 Java upatches: " "$WORK/rejoin.err" &&
	grep -q "^upatch tree sync: 2 Java upatches: " "$WORK/rejoin.err" &&
	no_op_asks rejoin
'

test_expect_success 'the shield of the snapshot that the segment deletes comes and goes' '
	eventually jvm_said JVM 015 uninstalled &&
	[ "$(said_015 JVM)" = "installed uninstalled " ]
'

test_done

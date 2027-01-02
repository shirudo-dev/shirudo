#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7132 -- a node leaves a tree of Java upatches it walked through
# segments and joins it again through a snapshot, with a JVM running that
# started with the agent. The node leaves java-seg at seq 10 for
# java-empty: the leave unloads every shield of the tree and then
# java-agent, each measured with the reason tree_leave, and asks the JVM
# before java-agent goes, while its agent can still be told. The sync
# that starts the leave is killed after its first unload, and the next
# one finishes the leave and asks the JVM all the same: the JVM takes
# every shield of the tree out. Back on java-seg at the same head, the
# node joins through the snapshot at seq 8 and applies the segment of
# seq 9 and 10 after it, and asks the JVM once after each: the shield the
# snapshot holds and the segment deletes is installed and taken out
# again. After t7131, on java-seg at seq 10.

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

# How many Java unloads with the reason tree_leave the eventlog holds from
# line $1 on.
leave_unloads_from() {
	java_unloads_from "$1" | grep -c " tree_leave$" || :
}

java_registry_start || test_skip_all "the registry did not start"
agent_jvm JVM
eventually catches_quit "$JVM" && eventually jvm_said JVM 016 installed ||
	test_skip_all "the JVM did not take the shields of the node"

# The sync that leaves, killed once the eventlog holds its first unload. A
# test body runs in a subshell, which could not reap it. Each unload
# extends the register, so java-agent, which leaves last, is still loaded.
BEFORE=$(wc -l </var/lib/shirudo/eventlog)
tree_configure java-empty >/dev/null
serve java-empty 1
BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync >/dev/null 2>"$WORK/stopped.err" &
SYNC_PID=$!
STOPPED=
for _ in $(seq 600); do
	if [ "$(leave_unloads_from "$BEFORE")" -ge 1 ]; then
		kill -9 "$SYNC_PID" 2>/dev/null && STOPPED=yes
		break
	fi
	sleep 0.02
done
wait "$SYNC_PID" 2>/dev/null || :

test_expect_success 'a leave stopped after its first unload has java-agent still loaded' '
	[ "$STOPPED" = yes ] &&
	[ -e /var/lib/shirudo/bpm/tree-leaving.json ] &&
	archived java-agent &&
	[ "$(leave_unloads_from "$BEFORE")" -lt 4 ] ||
	{ cat "$WORK/stopped.err" >&2; false; }
'

test_expect_success 'the next sync finishes the leave, java-agent last' '
	sync_as leave &&
	[ "$(tree_state_field tree_id)" = shirudo-test-java-empty ] &&
	java_unloads_from "$BEFORE" >"$WORK/unloads" &&
	printf "%s tree_leave\n" $SHIELDS | sort | diff -u - "$WORK/unloads" &&
	python3 - /var/lib/shirudo/eventlog "$BEFORE" <<-\PY &&
	import json, sys
	lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
	names = [json.loads(l)["upatch"]["name"] for l in lines[int(sys.argv[2]):]
	         if json.loads(l)["type"] == "java_unload"]
	assert names[-1] == "java-agent", names
	PY
	[ ! -e "$INDEX" ] &&
	for name in $SHIELDS; do
		! archived "$name" || return 1
	done ||
	{ cat "$WORK/stopped.err" "$WORK/leave.err" >&2; false; }
'

test_expect_success 'it asked the JVM before java-agent went, and the JVM took every shield out' '
	grep -q "^upatch tree leave: .* running JVMs applied the Java shields" "$WORK/leave.err" &&
	eventually jvm_said JVM 011 uninstalled &&
	eventually jvm_said JVM 013 uninstalled &&
	eventually jvm_said JVM 016 uninstalled ||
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

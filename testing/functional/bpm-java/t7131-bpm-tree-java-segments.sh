#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7131 -- a node that follows a tree of Java upatches walks its
# segments, with a JVM running that started with the agent. Each segment
# asks the JVM once:
#
# - the segment of seq 5 and 6 adds and deletes one shield: one ask, and
#   the JVM never installs it;
# - a sync from seq 6 to the head the tenth append left walks the segment
#   of seq 7 and 8 and the one of seq 9 and 10, and asks the JVM twice. A
#   shield the first adds and the second deletes is installed and taken
#   out again, as the pages say, and the shield the first deletes and the
#   one the second adds follow.
#
# After t7130, on java-seg at seq 4.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"

WORK=$(mktemp -d)
. ./functional/bpm-java/java-tree-lib.sh
JVM=

for fixture in "$SOURCE/port" "$SOURCE/shirudo/java-seg/manifests/g10" \
	"$SHIRUDO_TEST_FIXTURES_DIR/idle-shield.jar" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-java-seg.img" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing fixture: $fixture"
done
[ "$(tree_state_field tree_id)" = shirudo-test-java-seg ] &&
	[ "$(tree_state_field last_seq)" = 4 ] ||
	test_skip_all "tree state is not where t7130 leaves it"

cleanup() {
	java_tree_cleanup
	rm -rf "$WORK"
}
trap cleanup EXIT

# The lines of JVM <var> about shield 015, in order.
said_015() {
	grep -E "^idle shield many-015 " "$WORK/$1.log" | cut -d" " -f4 | tr "\n" " "
}

java_registry_start || test_skip_all "the registry did not start"
agent_jvm JVM

test_expect_success 'a JVM started with the agent runs the shields of the node' '
	eventually catches_quit "$JVM" &&
	eventually jvm_said JVM 011 installed &&
	eventually jvm_said JVM 012 installed &&
	eventually jvm_said JVM 013 installed
'

test_expect_success 'an add and a delete in one segment: one ask, never installed' '
	serve java-seg 6 &&
	sync_as cancel &&
	[ "$(tree_state_field last_seq)" = 6 ] &&
	pass_of cancel 2 &&
	no_op_asks cancel &&
	! indexed shirudo-test-jseg-4 &&
	! archived shirudo-test-jseg-4 &&
	! jvm_said JVM 014 installed
'

test_expect_success 'a walk over two segments asks the JVM once for each' '
	serve java-seg 10 &&
	sync_as walk &&
	[ "$(tree_state_field last_seq)" = 10 ] &&
	[ "$(passes walk)" = 2 ] &&
	[ "$(grep -c "^upatch tree sync: 2 Java upatches: " "$WORK/walk.err")" = 2 ] &&
	no_op_asks walk ||
	{ cat "$WORK/walk.err" >&2; false; }
'

test_expect_success 'a shield added in one segment and deleted in the next comes and goes' '
	eventually jvm_said JVM 015 uninstalled &&
	[ "$(said_015 JVM)" = "installed uninstalled " ] &&
	! indexed shirudo-test-jseg-5
'

test_expect_success 'the other changes of the walk reach the JVM' '
	eventually jvm_said JVM 012 uninstalled &&
	eventually jvm_said JVM 016 installed &&
	! indexed shirudo-test-jseg-2 &&
	indexed shirudo-test-jseg-6
'

test_done

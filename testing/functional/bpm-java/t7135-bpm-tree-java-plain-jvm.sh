#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7135 -- a JVM that runs no agent while the node's tree takes Java
# shields away. The node follows java-late, where t7134 left it at seq 5
# with java-agent and jlate-1 to jlate-4, and two JVMs run: one started
# with the agent, which runs the four shields, and one without options,
# which runs none.
#
# - a sync of one delete asks the JVMs once: the JVM with the agent takes
#   the shield out, and the one without is counted and left alone, as
#   the sync has nothing to take out of it;
# - a sync of an add and a delete counts a load, so it asks that JVM
#   too: it takes the agent and the shields of the index;
# - a leave of the tree, with another JVM that runs no agent: every
#   Java upatch goes, with one ask for the three shields before
#   java-agent goes, and that JVM is left alone.
#
# The last test of the family: it leaves the node on java-empty.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"

WORK=$(mktemp -d)
. ./functional/bpm-java/java-tree-lib.sh
AGENT=
PLAIN=
LATER=

for fixture in "$SOURCE/port" "$SOURCE/shirudo/java-late/manifests/g8" \
	"$SOURCE/shirudo/java-empty/manifests/g1" \
	"$SHIRUDO_TEST_FIXTURES_DIR/idle-shield.jar" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-java-empty.img" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing fixture: $fixture"
done
[ "$(tree_state_field tree_id)" = shirudo-test-java-late ] &&
	[ "$(tree_state_field last_seq)" = 5 ] ||
	test_skip_all "tree state is not where t7134 leaves it"

cleanup() {
	java_tree_cleanup
	rm -rf "$WORK"
}
trap cleanup EXIT

java_registry_start || test_skip_all "the registry did not start"
agent_jvm AGENT
idle_jvm PLAIN

test_expect_success 'a JVM with the agent runs the four shields, one without runs none' '
	eventually catches_quit "$AGENT" &&
	eventually catches_quit "$PLAIN" &&
	eventually jvm_said AGENT 021 installed &&
	eventually jvm_said AGENT 024 installed &&
	runs_no_agent PLAIN
'

test_expect_success 'a sync of one delete leaves the JVM without the agent alone' '
	serve java-late 6 &&
	sync_as delete &&
	[ "$(tree_state_field last_seq)" = 6 ] &&
	pass_of delete 1 &&
	no_op_asks delete &&
	[ "$(no_agent_of "$WORK/delete.err" "tree sync")" = 1 ] &&
	eventually jvm_said AGENT 021 uninstalled &&
	runs_no_agent PLAIN ||
	{ cat "$WORK/delete.err" "$WORK/PLAIN.log" >&2; false; }
'

test_expect_success 'a sync of an add and a delete asks it, and it takes the shields' '
	serve java-late 8 &&
	sync_as mixed &&
	[ "$(tree_state_field last_seq)" = 8 ] &&
	pass_of mixed 2 &&
	[ "$(no_agent_of "$WORK/mixed.err" "tree sync")" = 0 ] &&
	eventually jvm_said PLAIN 025 installed &&
	eventually jvm_said PLAIN 023 installed &&
	eventually jvm_said PLAIN 024 installed &&
	! jvm_said PLAIN 022 installed &&
	eventually jvm_said AGENT 022 uninstalled &&
	eventually jvm_said AGENT 025 installed ||
	{ cat "$WORK/mixed.err" "$WORK/PLAIN.log" >&2; false; }
'

# The first JVM without the agent has it now.
idle_jvm LATER

test_expect_success 'a leave takes every shield out and leaves a JVM without the agent alone' '
	eventually catches_quit "$LATER" &&
	tree_configure java-empty >/dev/null &&
	serve java-empty 1 &&
	sync_as leave &&
	[ "$(tree_state_field tree_id)" = shirudo-test-java-empty ] &&
	[ "$(grep -cE "^upatch tree leave: [0-9]+ Java upatch(es)?: " "$WORK/leave.err")" = 1 ] &&
	grep -q "^upatch tree leave: 3 Java upatches: " "$WORK/leave.err" &&
	[ "$(no_agent_of "$WORK/leave.err" "tree leave")" = 1 ] &&
	[ ! -e "$INDEX" ] &&
	eventually jvm_said AGENT 023 uninstalled &&
	eventually jvm_said AGENT 025 uninstalled &&
	eventually jvm_said PLAIN 025 uninstalled &&
	runs_no_agent LATER ||
	{ cat "$WORK/leave.err" "$WORK/LATER.log" >&2; false; }
'

test_done

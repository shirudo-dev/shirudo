#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7129 -- the Java operations of one segment, java-ops, while a JVM runs
# that started without the agent. Each sync asks the JVM once, after its
# operations, and no load or unload asks it itself:
#
# - a shield added before java-agent: the shield's load asks nothing, as
#   no agent is loaded, and the agent's does, so the JVM takes the agent
#   and the shield;
# - three adds, then two deletes;
# - an add and a delete of one shield, which leave the index as it was:
#   the JVM is asked, and never installs the shield;
# - java-agent deleted, with an add after it: no JVM is asked, the index
#   goes, and the JVM, which finds it gone, takes its shields out;
# - java-agent added again: the JVM takes the shields of the index;
# - two adds of which the registry serves the second's artifact no more:
#   the sync stops there, and the JVM is asked for the first.
#
# The first test of its own VM: the node starts without a tree, and t7130
# goes on from where this one leaves it.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"

WORK=$(mktemp -d)
. ./functional/bpm-java/java-tree-lib.sh
JVM=

for fixture in "$SOURCE/port" "$SOURCE/shirudo/java-ops/manifests/g14" \
	"$SOURCE/shirudo/java-ops/manifests/s14" \
	"$SHIRUDO_TEST_FIXTURES_DIR/idle-shield.jar" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-java-ops.img" \
	./helper/test-oci-registry.py ./helper/tree_head.py
do
	[ -s "$fixture" ] || test_skip_all "missing fixture: $fixture"
done
[ ! -e "$TREE_STATE_FILE" ] || test_skip_all "the node already follows a tree"

cleanup() {
	java_tree_cleanup
	rm -rf "$WORK"
}
trap cleanup EXIT

java_registry_start || test_skip_all "the registry did not start"
idle_jvm JVM

test_expect_success 'a shield before java-agent: one ask, the JVM takes both' '
	eventually catches_quit "$JVM" &&
	tree_configure java-ops >/dev/null &&
	serve java-ops 2 &&
	sync_as first &&
	[ "$(tree_state_field tree_id)" = shirudo-test-java-ops ] &&
	[ "$(tree_state_field last_seq)" = 2 ] &&
	grep -q "^upatch load: shirudo-test-jops-1: no java-agent upatch is loaded" "$WORK/first.err" &&
	[ "$(passes first)" = 1 ] &&
	no_op_asks first &&
	indexed shirudo-test-jops-1 &&
	eventually jvm_said JVM 001 installed
'

test_expect_success 'three adds: one ask, the JVM installs the three' '
	serve java-ops 5 &&
	sync_as adds &&
	[ "$(tree_state_field last_seq)" = 5 ] &&
	pass_of adds 3 &&
	no_op_asks adds &&
	eventually jvm_said JVM 002 installed &&
	eventually jvm_said JVM 003 installed &&
	eventually jvm_said JVM 004 installed
'

test_expect_success 'two deletes: one ask, the JVM takes the two out' '
	serve java-ops 7 &&
	sync_as deletes &&
	[ "$(tree_state_field last_seq)" = 7 ] &&
	pass_of deletes 2 &&
	no_op_asks deletes &&
	! indexed shirudo-test-jops-2 && ! indexed shirudo-test-jops-3 &&
	eventually jvm_said JVM 002 uninstalled &&
	eventually jvm_said JVM 003 uninstalled
'

test_expect_success 'an add and a delete of one shield: one ask, never installed' '
	serve java-ops 9 &&
	sync_as cancel &&
	[ "$(tree_state_field last_seq)" = 9 ] &&
	pass_of cancel 2 &&
	! indexed shirudo-test-jops-5 &&
	! archived shirudo-test-jops-5 &&
	! jvm_said JVM 005 installed
'

test_expect_success 'java-agent deleted, then an add: no ask, the JVM takes its shields out' '
	serve java-ops 11 &&
	sync_as noagent &&
	[ "$(tree_state_field last_seq)" = 11 ] &&
	[ "$(passes noagent)" = 0 ] &&
	no_op_asks noagent &&
	[ ! -e "$INDEX" ] &&
	archived shirudo-test-jops-6 &&
	grep -q "java-agent: the running JVMs take out the Java shields they run" \
		"$WORK/noagent.err" &&
	eventually jvm_said JVM 001 uninstalled &&
	eventually jvm_said JVM 004 uninstalled &&
	! jvm_said JVM 006 installed
'

test_expect_success 'java-agent again: one ask, the JVM takes the index' '
	serve java-ops 12 &&
	sync_as agent &&
	[ "$(tree_state_field last_seq)" = 12 ] &&
	pass_of agent 1 &&
	indexed shirudo-test-jops-1 && indexed shirudo-test-jops-4 &&
	indexed shirudo-test-jops-6 &&
	eventually jvm_said JVM 006 installed
'

test_expect_success 'an add whose artifact is gone stops the sync, the one before is asked for' '
	unserve java-ops 14 14 &&
	serve java-ops 14 &&
	! sync_as failed &&
	grep -q "artifact_fetch_or_verify failed at seq 14" "$WORK/failed.err" &&
	[ "$(tree_state_field last_seq)" = 13 ] &&
	pass_of failed 1 &&
	indexed shirudo-test-jops-7 &&
	! archived shirudo-test-jops-8 &&
	eventually jvm_said JVM 007 installed ||
	{ cat "$WORK/failed.err" >&2; false; }
'

test_done

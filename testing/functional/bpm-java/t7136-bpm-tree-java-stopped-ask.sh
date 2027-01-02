#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7136 -- a sync killed between a Java unload and the one ask of its
# segment leaves the running JVMs to be asked. The node joins java-stop
# at seq 3, java-agent and two shields, with a JVM that runs both. The
# sync of the two deletes is killed once its first unload changed the
# index: it no longer names the shield, the JVM still runs it, and
# /run/shirudo-java/unasked says so. The next sync finds no publication,
# as the registry no longer serves the reference, and fails, but asks the
# JVM first: the JVM takes the shield out. A sync of the whole tree then
# unloads the other shield. The last four operations replace java-agent
# between the adds of the two shields: the sync is stopped once
# /run/shirudo-java/apply is back, with the second shield still to come,
# and the JVM runs the first. After t7135, on java-empty, where it leaves
# the node again: the last test of the family.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"

WORK=$(mktemp -d)
. ./functional/bpm-java/java-tree-lib.sh
JVM=
UNASKED=/run/shirudo-java/unasked
APPLY=/run/shirudo-java/apply
REFERENCE="$SERVED/shirudo/java-stop/manifests/java-stop"

for fixture in "$SOURCE/port" "$SOURCE/shirudo/java-stop/manifests/g9" \
	"$SOURCE/shirudo/java-empty/manifests/g1" \
	"$SHIRUDO_TEST_FIXTURES_DIR/idle-shield.jar" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-java-stop.img" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-java-empty.img" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing fixture: $fixture"
done

cleanup() {
	java_tree_cleanup
	rm -rf "$WORK"
}
trap cleanup EXIT

# The last thing the JVM of variable $1 said of the shield many-<$2>.
jvm_last_said() {
	sed -n "s/^idle shield many-$2 \\(.*\\)/\\1/p" "$WORK/$1.log" | tail -1
}

jvm_runs() {
	[ "$(jvm_last_said "$1" "$2")" = installed ]
}

java_registry_start || test_skip_all "the registry did not start"

test_expect_success 'the node joins java-stop with java-agent and two shields' '
	tree_configure java-stop >/dev/null &&
	serve java-stop 3 &&
	sync_as join &&
	[ "$(tree_state_field tree_id)" = shirudo-test-java-stop ] &&
	[ "$(tree_state_field last_seq)" = 3 ] &&
	indexed shirudo-test-jstop-1 && indexed shirudo-test-jstop-2 &&
	[ ! -e "$UNASKED" ] ||
	{ cat "$WORK/join.err" >&2; false; }
'

agent_jvm JVM

test_expect_success 'a JVM started with the agent runs both shields' '
	eventually catches_quit "$JVM" &&
	eventually jvm_said JVM 026 installed &&
	eventually jvm_said JVM 027 installed
'

# The sync of the two deletes, killed once the index no longer names the
# first shield. A test body runs in a subshell, which could not reap it.
# Each unload extends the register, so the second is under way or to come.
serve java-stop 5
BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync >/dev/null 2>"$WORK/stopped.err" &
SYNC_PID=$!
STOPPED=
for _ in $(seq 600); do
	if ! indexed shirudo-test-jstop-1; then
		kill -9 "$SYNC_PID" 2>/dev/null && STOPPED=yes
		break
	fi
	sleep 0.02
done
wait "$SYNC_PID" 2>/dev/null || :

test_expect_success 'a sync killed after its first unload leaves the JVM unasked' '
	[ "$STOPPED" = yes ] &&
	! indexed shirudo-test-jstop-1 &&
	archived java-agent &&
	[ -e "$UNASKED" ] &&
	! grep -q "^upatch tree sync: .* running JVMs" "$WORK/stopped.err" &&
	sleep 3 &&
	! jvm_said JVM 026 uninstalled ||
	{ cat "$WORK/stopped.err" "$WORK/JVM.log" >&2; false; }
'

test_expect_success 'the next sync asks the JVM though it finds no publication' '
	mv "$REFERENCE" "$REFERENCE.away" &&
	! sync_as repair &&
	grep -q "^upatch tree sync: the Java shields: .* running JVMs" "$WORK/repair.err" &&
	[ ! -e "$UNASKED" ] &&
	eventually jvm_said JVM 026 uninstalled ||
	{ cat "$WORK/repair.err" "$WORK/JVM.log" >&2; false; }
'

test_expect_success 'a sync that has nothing left unasked asks no JVM' '
	! sync_as quiet &&
	! grep -q "running JVMs" "$WORK/quiet.err" ||
	{ cat "$WORK/quiet.err" >&2; false; }
'

test_expect_success 'a sync of the whole tree unloads the other shield' '
	serve java-stop 5 &&
	sync_as finish &&
	[ "$(tree_state_field last_seq)" = 5 ] &&
	! indexed shirudo-test-jstop-2 &&
	[ ! -e "$UNASKED" ] &&
	eventually jvm_said JVM 027 uninstalled ||
	{ cat "$WORK/finish.err" "$WORK/JVM.log" >&2; false; }
'

# The sync that replaces java-agent, stopped after the new one's load. The
# unload removes apply, and only what follows the new load writes it again.
serve java-stop 9
BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync >/dev/null 2>"$WORK/replace.err" &
SYNC_PID=$!
GONE=
STOPPED=
for _ in $(seq 3000); do
	kill -0 "$SYNC_PID" 2>/dev/null || break
	if [ ! -e "$APPLY" ]; then
		GONE=yes
	elif [ -n "$GONE" ]; then
		kill -STOP "$SYNC_PID" && STOPPED=yes
		break
	fi
	sleep 0.01
done

test_expect_success 'a JVM runs its shields again before the sync that replaced java-agent ends' '
	[ "$STOPPED" = yes ] &&
	indexed shirudo-test-jstop-1 &&
	! indexed shirudo-test-jstop-2 &&
	sleep 3 &&
	jvm_runs JVM 026 ||
	{ cat "$WORK/replace.err" "$WORK/JVM.log" >&2; false; }
'

kill -CONT "$SYNC_PID" 2>/dev/null || :
REPLACED=0
wait "$SYNC_PID" 2>/dev/null || REPLACED=$?

test_expect_success 'that sync ends with both shields in the JVM' '
	[ "$REPLACED" = 0 ] &&
	[ "$(tree_state_field last_seq)" = 9 ] &&
	[ ! -e "$UNASKED" ] &&
	eventually jvm_runs JVM 026 &&
	eventually jvm_runs JVM 027 ||
	{ cat "$WORK/replace.err" "$WORK/JVM.log" >&2; false; }
'

test_expect_success 'the node leaves for java-empty' '
	tree_configure java-empty >/dev/null &&
	serve java-empty 1 &&
	sync_as leave &&
	[ "$(tree_state_field tree_id)" = shirudo-test-java-empty ] &&
	[ ! -e "$INDEX" ] && [ ! -e "$UNASKED" ] ||
	{ cat "$WORK/leave.err" >&2; false; }
'

test_done

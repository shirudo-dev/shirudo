#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7134 -- JVMs that start while a sync loads Java upatches. The node
# leaves java-seg, where t7133 left it, for java-late, one segment of
# java-agent and the shields jlate-1 to jlate-4. The registry holds the
# fetch of jlate-3 so that the sync stops after java-agent, jlate-1 and
# jlate-2 are loaded, and two JVMs start then: one without options, one
# with the agent and the index as they are at that point. The sync asks
# the JVMs once, after the segment, and both end up with all four
# shields: the first through an attach, the second from the apply file.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"

WORK=$(mktemp -d)
. ./functional/bpm-java/java-tree-lib.sh
IDLE=
OPTS=
HELD=

for fixture in "$SOURCE/port" "$SOURCE/shirudo/java-late/manifests/g5" \
	"$SOURCE/shirudo/java-late/manifests/s5" \
	"$SHIRUDO_TEST_FIXTURES_DIR/idle-shield.jar" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-java-late.img" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing fixture: $fixture"
done
[ "$(tree_state_field tree_id)" = shirudo-test-java-seg ] ||
	test_skip_all "tree state is not where t7133 leaves it"

cleanup() {
	[ -z "$HELD" ] || rm -f "$HELD.hold" || true
	java_tree_cleanup
	rm -rf "$WORK"
}
trap cleanup EXIT

# artifact_manifest <tree> <k> <seq>: the manifest the registry serves
# for the artifact of operation <seq> in the segment the k-th append to
# <tree> named.
artifact_manifest() {
	python3 - "$SERVED" "$1" "$2" "$3" <<-'PY'
	import pathlib, sys
	sys.path.insert(0, "helper")
	import tree_head
	served, tree, k, seq = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
	seg = tree_head.publication(served / "shirudo" / tree, "s" + k)
	art = [op["artifact"] for op in seg["doc"]["operations"] if op["seq"] == seq][0]
	path = art["repository"].split("/", 3)[3]
	print(served / path / "manifests" / art["manifest_digest"])
	PY
}

java_registry_start || test_skip_all "the registry did not start"
serve java-late 5
HELD=$(artifact_manifest java-late 5 4) || test_skip_all "no artifact of jlate-3"
echo 1 >"$HELD.hold"

# The sync runs in the background of the script, which can reap it; a
# case body is a subshell. Its exit status goes to $WORK/late.rc.
tree_configure java-late >/dev/null 2>"$WORK/configure.err" ||
	test_skip_all "config-tree-java-late did not activate"
{ sync_as late; echo $? >"$WORK/late.rc"; } &
SYNC=$!

test_expect_success 'the sync stops at jlate-3 with java-agent, jlate-1 and jlate-2 loaded' '
	eventually test -e "$HELD.held" &&
	[ ! -e "$WORK/late.rc" ] &&
	archived java-agent &&
	archived shirudo-test-jlate-1 && archived shirudo-test-jlate-2 &&
	! archived shirudo-test-jlate-3 &&
	indexed shirudo-test-jlate-2 ||
	{ cat "$WORK/late.err" >&2; false; }
'

idle_jvm IDLE
agent_jvm OPTS

test_expect_success 'two JVMs start while the sync is stopped' '
	eventually catches_quit "$IDLE" &&
	eventually catches_quit "$OPTS" &&
	[ ! -e "$WORK/late.rc" ] &&
	eventually grep -q "^shirudo agent: started" "$WORK/OPTS.log" ||
	{ cat "$WORK/OPTS.log" >&2; false; }
'

rm -f "$HELD.hold"
wait "$SYNC" 2>/dev/null || true

test_expect_success 'the sync loads jlate-3 and jlate-4 and asks the JVMs once' '
	[ "$(cat "$WORK/late.rc")" = 0 ] &&
	[ "$(tree_state_field tree_id)" = shirudo-test-java-late ] &&
	archived shirudo-test-jlate-4 &&
	pass_of late 5 &&
	no_op_asks late ||
	{ cat "$WORK/late.err" >&2; false; }
'

test_expect_success 'the JVM started without options takes the four shields' '
	eventually jvm_said IDLE 021 installed &&
	eventually jvm_said IDLE 022 installed &&
	eventually jvm_said IDLE 023 installed &&
	eventually jvm_said IDLE 024 installed ||
	{ cat "$WORK/IDLE.log" >&2; false; }
'

test_expect_success 'the JVM started with the agent takes the four shields once each' '
	eventually jvm_said OPTS 023 installed &&
	eventually jvm_said OPTS 024 installed &&
	for n in 021 022 023 024; do
		echo "$(grep -cx "idle shield many-$n installed" "$WORK/OPTS.log")"
	done | tr "\n" " " >"$WORK/opts-counts" &&
	[ "$(cat "$WORK/opts-counts")" = "1 1 1 1 " ] ||
	{ cat "$WORK/OPTS.log" >&2; false; }
'

test_done

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7128 -- a node leaves a tree of two Java shields while a JVM runs the
# agent. The leave unloads both, each measured with the reason
# tree_leave, and asks the JVM once, after the two: the JVM applies the
# index without them. Runs after t7127, on the publication it left the
# node at, and leaves the node on the second tree of the registry.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
REGISTRY="$FIXTURES/tree-oci"
SHIELDS="shirudo-test-java-watch shirudo-test-java-watch-other"
INDEX=/run/shirudo-java/index
EVENTLOG=/var/lib/shirudo/eventlog
WORK=$(mktemp -d)
JVM=

for fixture in \
	"$REGISTRY/shirudo/upatch-tree-java/manifests/stable" \
	"$REGISTRY/shirudo/upatch-tree-move/manifests/stable" \
	"$FIXTURES/java-agent.upatch" \
	"$FIXTURES/java-agent.unload.upatch" \
	"$FIXTURES/idle-shield.jar" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-java-tree.img" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-migrate-b.img" \
	"./helper/test-oci-registry.py"
do
	[ -s "$fixture" ] || test_skip_all "missing tree fixture: $fixture"
done

[ "$(tree_state_field tree_id)" = shirudo-test-tree ] &&
	[ "$(tree_state_field last_seq)" = 26 ] ||
	test_skip_all "tree state is not where t7127 leaves it"

cleanup()
{
	tree_registry_stop
	[ -z "$JVM" ] || kill -9 "$JVM" 2>/dev/null || true
	for name in $SHIELDS; do
		[ ! -e "/var/lib/shirudo/upatches/$name.upatch" ] ||
			"$SHIRUDO_BIN" upatch unload \
				"$FIXTURES/$name.unload.upatch" >/dev/null 2>&1 || true
	done
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/java-agent.unload.upatch" >/dev/null 2>&1 || true
	tree_cleanup_config
	rm -rf "$WORK"
}
trap cleanup EXIT

# The eventlog's Java unloads from line $1 on, one a line: the upatch
# and why.
java_unloads_from() {
	python3 - "$EVENTLOG" "$1" <<-'PY'
	import json, sys
	lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
	for line in lines[int(sys.argv[2]):]:
	    r = json.loads(line)
	    if r["type"] == "java_unload":
	        print(r["upatch"]["name"], r.get("reason", "-"))
	PY
}

# The JVM installs its SIGQUIT handler while it starts.
catches_quit() {
	python3 -c '
import sys
for line in open("/proc/%s/status" % sys.argv[1]):
    if line.startswith("SigCgt:"):
        sys.exit(0 if int(line.split()[1], 16) & (1 << 2) else 1)
sys.exit(1)' "$1"
}

eventually() {
	i=0
	while [ $i -lt 120 ]; do
		"$@" && return 0
		sleep 0.5
		i=$((i + 1))
	done
	return 1
}

tree_registry_start "$REGISTRY" "$WORK"
env -u JAVA_TOOL_OPTIONS -u JDK_JAVA_OPTIONS \
	java -cp "$FIXTURES/idle-shield.jar" shirudo.test.Sleep \
	>"$WORK/jvm.log" 2>&1 &
JVM=$!

test_expect_success 'java-agent loads and the JVM takes the agent' '
	eventually catches_quit "$JVM" &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/java-agent.upatch" >/dev/null 2>&1 &&
	! grep -q "^shield " "$INDEX"
'

test_expect_success 'the node joins the tree of two Java shields' '
	tree_configure java-tree &&
	tree_sync "$WORK/join.json" 2>"$WORK/join.err" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-java-tree ] &&
	[ "$(report_field last_seq <"$WORK/join.json")" = 2 ] &&
	for name in $SHIELDS; do
		grep -qx "shield $name [0-9a-f]\{64\}" "$INDEX" || return 1
	done
'

test_expect_success 'the leave unloads both shields and asks the JVM once' '
	before=$(wc -l <"$EVENTLOG") &&
	tree_configure migrate-b &&
	tree_sync "$WORK/leave.json" 2>"$WORK/leave.err" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-move ] &&
	! grep -q "^shield " "$INDEX" &&
	java_unloads_from "$before" | sort >"$WORK/unloads" &&
	printf "%s tree_leave\n" $SHIELDS | sort | diff -u - "$WORK/unloads" &&
	[ "$(grep -c "upatch tree leave: 2 Java upatches: 1 running JVMs applied" "$WORK/leave.err")" = 1 ] &&
	! grep -q "upatch leave: shirudo-test-java-watch[a-z-]*: .* running JVMs" "$WORK/leave.err" ||
	{ cat "$WORK/leave.err" >&2; false; }
'

test_done

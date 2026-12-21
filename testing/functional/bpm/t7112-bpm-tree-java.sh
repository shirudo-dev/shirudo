#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7112 -- a Java shield through the tree, with java-agent loaded: an add
# installs its jar and names it in the index of shields under a
# java_load, and a delete takes it out of the index again under a
# java_unload. A JVM runs meanwhile, which each sync asks once, after its
# operations, and no load or unload asks. Runs after t7111, on the tree it
# left.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
REGISTRY="$FIXTURES/tree-oci"
TREE_REPO="$REGISTRY/shirudo/upatch-tree"
NAME=shirudo-test-java
JAR=/run/shirudo-java/$NAME.jar
ARCHIVE=/var/lib/shirudo/upatches/$NAME.upatch
INDEX=/run/shirudo-java/index
EVENTLOG=/var/lib/shirudo/eventlog
WORK=$(mktemp -d)
JVM=

for fixture in \
	"$TREE_REPO/manifests/java-added" \
	"$TREE_REPO/manifests/java-deleted" \
	"$FIXTURES/$NAME.jar" \
	"$FIXTURES/$NAME.unload.upatch" \
	"$FIXTURES/java-agent.upatch" \
	"$FIXTURES/java-agent.unload.upatch" \
	"$FIXTURES/idle-shield.jar" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-java-added.img" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-java-deleted.img" \
	"./helper/test-oci-registry.py"
do
	[ -s "$fixture" ] || test_skip_all "missing tree fixture: $fixture"
done

[ "$(tree_state_field tree_id)" = shirudo-test-tree ] &&
	[ "$(tree_state_field last_seq)" = 22 ] &&
	[ ! -e "$ARCHIVE" ] ||
	test_skip_all "tree state is not where t7111 leaves it"

cleanup()
{
	tree_registry_stop
	[ -z "$JVM" ] || kill -9 "$JVM" 2>/dev/null || true
	if [ -e "$ARCHIVE" ]; then
		"$SHIRUDO_BIN" upatch unload "$FIXTURES/$NAME.unload.upatch" >/dev/null 2>&1 || true
	fi
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/java-agent.unload.upatch" >/dev/null 2>&1 || true
	tree_cleanup_config
	rm -rf "$WORK"
}
trap cleanup EXIT

# Whether the eventlog holds an event of type $1 for the upatch.
has_event() {
	python3 - "$EVENTLOG" "$1" "$NAME" <<-'PY'
	import json, sys
	for line in open(sys.argv[1], encoding="utf-8"):
	    r = json.loads(line)
	    if r["type"] == sys.argv[2] and \
	       r.get("upatch", {}).get("name") == sys.argv[3]:
	        sys.exit(0)
	sys.exit(1)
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

# sync_asks_once <err>: the sync asked the JVMs once, for its one Java
# operation, and that operation's load or unload did not.
sync_asks_once() {
	[ "$(grep -c "upatch tree sync: 1 Java upatch: .* running JVMs applied" "$1")" = 1 ] &&
	! grep -q "upatch [a-z]*load: $NAME: .* running JVMs applied" "$1"
}

tree_registry_start "$REGISTRY" "$WORK"
env -u JAVA_TOOL_OPTIONS -u JDK_JAVA_OPTIONS \
	java -cp "$FIXTURES/idle-shield.jar" shirudo.test.Sleep \
	>"$WORK/jvm.log" 2>&1 &
JVM=$!

test_expect_success 'java-agent loads' '
	eventually catches_quit "$JVM" &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/java-agent.upatch" >/dev/null 2>&1 &&
	! grep -q "^shield " "$INDEX"
'

test_expect_success 'an add installs the jar and names it in the index' '
	tree_configure java-added &&
	tree_sync "$WORK/added.json" 2>"$WORK/added.err" &&
	[ "$(report_field applied <"$WORK/added.json")" = 1 ] &&
	[ "$(report_field last_seq <"$WORK/added.json")" = 23 ] &&
	cmp "$JAR" "$FIXTURES/$NAME.jar" &&
	grep -qx "shield $NAME [0-9a-f]\{64\}" "$INDEX" &&
	has_event java_load &&
	sync_asks_once "$WORK/added.err"
'

test_expect_success 'a delete takes the shield out of the index' '
	tree_configure java-deleted &&
	tree_sync "$WORK/deleted.json" 2>"$WORK/deleted.err" &&
	[ "$(report_field applied <"$WORK/deleted.json")" = 1 ] &&
	[ "$(report_field last_seq <"$WORK/deleted.json")" = 24 ] &&
	! cmp -s "$JAR" "$FIXTURES/$NAME.jar" &&
	! grep -q "^shield " "$INDEX" &&
	[ ! -e "$ARCHIVE" ] &&
	has_event java_unload &&
	sync_asks_once "$WORK/deleted.err"
'

test_done

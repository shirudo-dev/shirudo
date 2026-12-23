#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7133 -- bpm upgrade of a package that holds a Java shield, with a JVM
# running that started with the agent. The source jsrc of the segment
# registry, which config-tree-java-seg names, lists shirudo-test-jup
# 1.0.0, the shield many-017, and then 2.0.0, the shield many-018. The
# install has the JVM take 1.0.0; the upgrade has it take 1.0.0 out and
# 2.0.0 in, and the uninstall takes 2.0.0 out. Each command asks the JVM
# once, after all its loads and unloads, the upgrade once for the unload
# and the load together. A JVM started without the agent before the
# upgrade is asked, as the upgrade loads, and takes 2.0.0; one started
# before the uninstall, which only unloads, is left alone. After t7132,
# on java-seg, whose tree loads java-agent.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"

WORK=$(mktemp -d)
. ./functional/bpm-java/java-tree-lib.sh
JVM=
FRESH=
PLAIN=
PKG=shirudo-test-jup
INDEXES=$SERVED/jsrc/bpm-index/manifests

for fixture in "$SOURCE/port" "$SOURCE/jsrc/bpm-index/manifests/i1" \
	"$SOURCE/jsrc/bpm-index/manifests/i2" \
	"$SHIRUDO_TEST_FIXTURES_DIR/idle-shield.jar" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing fixture: $fixture"
done
[ "$(tree_state_field tree_id)" = shirudo-test-java-seg ] && archived java-agent ||
	test_skip_all "tree state is not where t7132 leaves it"

cleanup() {
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm uninstall "$PKG" >/dev/null 2>&1 || true
	java_tree_cleanup
	rm -rf "$WORK"
}
trap cleanup EXIT

bpm() {
	BPM_OCI_SCHEME=http NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 \
		"$SHIRUDO_BIN" bpm "$@"
}

# The eventlog's Java loads and unloads of the package's shield from line
# $1 on, in order.
java_events_from() {
	python3 - /var/lib/shirudo/eventlog "$1" "$PKG" <<-'PY'
	import json, sys
	lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
	for line in lines[int(sys.argv[2]):]:
	    r = json.loads(line)
	    if r["type"] in ("java_load", "java_unload") and r["upatch"]["name"] == sys.argv[3]:
	        print(r["type"])
	PY
}

# asked_once <file> <command> <n>: <command> asked the running JVMs once,
# for <n> Java upatches, and no load or unload asked them itself.
asked_once() {
	[ "$(grep -cE "^upatch $2: [0-9]+ Java upatch(es)?: " "$1")" = 1 ] &&
	grep -qE "^upatch $2: $3 Java upatch(es)?: " "$1" &&
	! grep -qE "^upatch (load|unload): [^:]+: [0-9]+ running JVMs" "$1"
}

java_registry_start || test_skip_all "the registry did not start"
agent_jvm JVM

test_expect_success 'bpm install of 1.0.0 has the JVM take its shield' '
	eventually catches_quit "$JVM" &&
	cp "$INDEXES/i1" "$INDEXES/stable" &&
	bpm repo update jsrc >/dev/null 2>"$WORK/update1.err" &&
	bpm install "jsrc/$PKG" >"$WORK/install.out" 2>&1 &&
	grep -q "bpm install: $PKG 1.0.0 installed from jsrc" "$WORK/install.out" &&
	asked_once "$WORK/install.out" "bpm install" 1 &&
	indexed "$PKG" &&
	eventually jvm_said JVM 017 installed ||
	{ cat "$WORK/update1.err" "$WORK/install.out" >&2; false; }
'

# An upgrade unloads and loads, and the load has it ask every JVM.
idle_jvm FRESH

test_expect_success 'bpm upgrade to 2.0.0 swaps the shield in the JVM in one ask' '
	eventually catches_quit "$FRESH" &&
	cp "$INDEXES/i2" "$INDEXES/stable" &&
	bpm repo update jsrc >/dev/null 2>&1 &&
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	bpm upgrade >"$WORK/upgrade.out" 2>&1 &&
	grep -q "bpm upgrade: $PKG upgraded from 1.0.0 to 2.0.0" "$WORK/upgrade.out" &&
	asked_once "$WORK/upgrade.out" "bpm upgrade" 2 &&
	[ "$(grep -c "^shield $PKG " "$INDEX")" = 1 ] &&
	java_events_from "$before" | tr "\n" " " >"$WORK/events" &&
	[ "$(cat "$WORK/events")" = "java_unload java_load " ] &&
	eventually jvm_said JVM 017 uninstalled &&
	eventually jvm_said JVM 018 installed ||
	{ cat "$WORK/upgrade.out" >&2; false; }
'

test_expect_success 'the upgrade hands a JVM without the agent the new shield' '
	[ "$(no_agent_of "$WORK/upgrade.out" "bpm upgrade")" = 0 ] &&
	eventually jvm_said FRESH 018 installed &&
	! jvm_said FRESH 017 installed ||
	{ cat "$WORK/upgrade.out" "$WORK/FRESH.log" >&2; false; }
'

test_expect_success 'a second bpm upgrade finds nothing newer' '
	bpm upgrade >"$WORK/again.out" 2>&1 &&
	! grep -q "upgraded from" "$WORK/again.out" &&
	! grep -q "Java upatch" "$WORK/again.out"
'

# An uninstall only unloads: it has nothing to take out of a JVM that
# runs no agent.
idle_jvm PLAIN

test_expect_success 'bpm uninstall takes the shield out of the JVM' '
	eventually catches_quit "$PLAIN" &&
	bpm uninstall "$PKG" >"$WORK/uninstall.out" 2>&1 &&
	asked_once "$WORK/uninstall.out" "bpm uninstall" 1 &&
	! indexed "$PKG" &&
	eventually jvm_said JVM 018 uninstalled &&
	eventually jvm_said FRESH 018 uninstalled
'

test_expect_success 'the uninstall leaves a JVM without the agent alone' '
	[ "$(no_agent_of "$WORK/uninstall.out" "bpm uninstall")" = 1 ] &&
	runs_no_agent PLAIN ||
	{ cat "$WORK/uninstall.out" "$WORK/PLAIN.log" >&2; false; }
'

test_done

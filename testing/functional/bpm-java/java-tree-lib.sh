# SPDX-License-Identifier: BSD-2-Clause
# shellcheck shell=sh
# Copyright (c) 2026 Authors of shirudo
#
# What the tests of the bpm-java family share: a copy of the segment
# registry served on its port, the heads a test moves a tree's reference
# to, an idle JVM, and what a sync said of the JVMs it asked. The trees
# and their operations are listed above build_java_trees in
# testing/vm/build-bundle-payload.sh. A test sources it after
# integration-lib.sh, with WORK set.

SOURCE="$SHIRUDO_TEST_FIXTURES_DIR/segments-oci"
SERVED="$WORK/registry"
INDEX=/run/shirudo-java/index
JAVA_SERVER_PID=
JVM_PIDS=

# Serve a copy of the segment registry on the port its artifacts name.
# Python can take several seconds to start in a guest that is still
# booting, so it gets 30.
java_registry_start() {
	port=$(cat "$SOURCE/port") &&
	cp -R "$SOURCE" "$SERVED" &&
	python3 ./helper/test-oci-registry.py --root "$SERVED" --port "$port" \
		--log "$WORK/requests.log" --ready-file "$WORK/ready" &
	JAVA_SERVER_PID=$!
	waited=0
	while [ $waited -lt 60 ]; do
		[ -e "$WORK/ready" ] && return 0
		sleep 0.5
		waited=$((waited + 1))
	done
	return 1
}

# Stop what the tests started: the registry and the JVMs.
java_tree_cleanup() {
	if [ -n "$JAVA_SERVER_PID" ]; then
		kill "$JAVA_SERVER_PID" 2>/dev/null || true
		wait "$JAVA_SERVER_PID" 2>/dev/null || true
	fi
	for pid in $JVM_PIDS; do
		kill -9 "$pid" 2>/dev/null || true
	done
}

# serve <tree> <k>: the reference <tree>, which the config image of the
# tree follows, names the head the k-th append to <tree> left.
serve() {
	cp "$SERVED/shirudo/$1/manifests/g$2" "$SERVED/shirudo/$1/manifests/$1"
}

# unserve <tree> <k> <seq>: the registry no longer serves the artifact of
# operation <seq> in the segment the k-th append to <tree> named.
unserve() {
	python3 - "$SERVED" "$1" "$2" "$3" <<-'PY'
	import pathlib, sys
	sys.path.insert(0, "helper")
	import tree_head
	served, tree, k, seq = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
	seg = tree_head.publication(served / "shirudo" / tree, "s" + k)
	art = [op["artifact"] for op in seg["doc"]["operations"] if op["seq"] == seq][0]
	path = art["repository"].split("/", 3)[3]
	(served / path / "manifests" / art["manifest_digest"]).unlink()
	PY
}

# sync_as <name>: bpm tree sync, its report in $WORK/<name>.json and what it
# said in $WORK/<name>.err.
sync_as() {
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync \
		--report "$WORK/$1.json" >/dev/null 2>"$WORK/$1.err"
}

# passes <name>: how many times sync_as <name> asked the running JVMs, one
# "upatch tree sync: <n> Java upatch(es):" line each.
passes() {
	grep -cE "^upatch tree sync: [0-9]+ Java upatch(es)?: " "$WORK/$1.err" || true
}

# pass_of <name> <n>: sync_as <name> asked them once, for <n> Java upatches.
pass_of() {
	[ "$(passes "$1")" = 1 ] &&
	if [ "$2" = 1 ]; then
		grep -q "^upatch tree sync: 1 Java upatch: " "$WORK/$1.err"
	else
		grep -q "^upatch tree sync: $2 Java upatches: " "$WORK/$1.err"
	fi
}

# no_op_asks <name>: no load or unload of sync_as <name> asked them itself.
no_op_asks() {
	! grep -qE "^upatch (load|unload|leave): [^:]+: [0-9]+ running JVMs" "$WORK/$1.err"
}

# idle_jvm <var>: a JVM without options that sleeps; what it and its
# agent print goes to $WORK/<var>.log and its pid to the variable.
idle_jvm() {
	env -u JAVA_TOOL_OPTIONS -u JDK_JAVA_OPTIONS \
		java -cp "$SHIRUDO_TEST_FIXTURES_DIR/idle-shield.jar" shirudo.test.Sleep \
		>"$WORK/$1.log" 2>&1 &
	eval "$1=$!"
	JVM_PIDS="$JVM_PIDS $!"
}

# agent_jvm <var>: as idle_jvm, a JVM started with the option a JVM on
# the node gets, which runs the agent with the index as it is now.
agent_jvm() {
	env -u JAVA_TOOL_OPTIONS -u JDK_JAVA_OPTIONS \
		java "-javaagent:/run/shirudo-java/java-agent.jar=2:shirudo.agent=$(sha256sum "$INDEX" | cut -d" " -f1)" \
		-cp "$SHIRUDO_TEST_FIXTURES_DIR/idle-shield.jar" shirudo.test.Sleep \
		>"$WORK/$1.log" 2>&1 &
	eval "$1=$!"
	JVM_PIDS="$JVM_PIDS $!"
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

# The JVM installs its SIGQUIT handler while it starts.
catches_quit() {
	python3 -c '
import sys
for line in open("/proc/%s/status" % sys.argv[1]):
    if line.startswith("SigCgt:"):
        sys.exit(0 if int(line.split()[1], 16) & (1 << 2) else 1)
sys.exit(1)' "$1"
}

# jvm_said <var> <n> <installed|uninstalled>: JVM <var> said the shield
# of fixtures/java-many number <n>, three digits, did that.
jvm_said() {
	grep -qx "idle shield many-$2 $3" "$WORK/$1.log"
}

# no_agent_of <file> <command>: how many JVMs the one ask of <command>
# in <file> left alone because they run no agent.
no_agent_of() {
	sed -n "s/^upatch $2: [0-9]* Java upatch[es]*: .* not reached, \([0-9]*\) run no agent\$/\1/p" "$1"
}

# runs_no_agent <var>: JVM <var> runs, and neither started the agent nor
# was handed one.
runs_no_agent() {
	eval "pid=\$$1" &&
	kill -0 "$pid" 2>/dev/null &&
	! grep -q "shirudo agent" "$WORK/$1.log" &&
	! grep -q "A Java agent has been loaded dynamically" "$WORK/$1.log"
}

# indexed <name>: the index of shields names the Java upatch <name>.
indexed() {
	grep -q "^shield $1 " "$INDEX"
}

# archived <name>: the node holds the archive of upatch <name>.
archived() {
	[ -e "/var/lib/shirudo/upatches/$1.upatch" ]
}

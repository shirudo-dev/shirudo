#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9128 -- Java shields at the scale the run asks for, on a fresh edge node
# and a registry that holds no tree: TEST_JAVA_FULL_SHIELDS idle shields,
# 8 by default and at most 100, and TEST_JAVA_FULL_JVMS JVMs that run
# through every sync, 2 by default and at most 16. The runtime of the test
# bundle walks at most 4 operations past a node's cursor, so the shields
# come in with the join, which starts at the newest snapshot, and the
# deletes go four at a time:
#
# - JVMs started without the agent before the tree, and one started with
#   -XX:-EnableDynamicAgentLoading, which refuses the agent;
# - java-agent and every shield appended before the node joins, the
#   last append sealing a segment, so that the join applies the snapshot
#   of java-agent and N - 1 shields and then the segment of the last:
#   one pass for each, and each JVM installs every shield;
# - a JVM started after it with the options of /run/environment.d runs
#   every shield from its start;
# - an add and a delete of one more shield in one sync: the JVMs are
#   asked once, and never install it;
# - two more shields added, then deleted in a sync that is killed after
#   its first unload, as a unit's timeout would: the JVMs still run that
#   shield, and the next sync asks them for it before it does anything
#   else;
# - a JVM started without the agent once the shields are in;
# - the first shields deleted, four in each sync, at most eight and at
#   most half of them: one pass a sync, and every JVM takes them out;
# - a tree service, which the config-assign image names, then names
#   another tree that accepts this one: the node leaves with java-agent
#   and the shields left, asks the JVMs once before java-agent goes, and
#   every JVM takes those shields out.
#
# The JVM that refuses the agent installs no shield, and no sync fails
# for it. Neither it nor the JVM started later runs the agent, so the
# deletes and the leave, which load nothing, count both and ask neither.
# The test prints how long each sync took and how long a JVM
# took to start with every shield.
#
# end2end/host.sh runs it alone, with END2END_SHARD=java, against a lone
# edge node. The idle shields are the jars of fixtures/java-many in the
# bundle, which the host signs into packages with the operator key.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
S=$REPO/shirudo
REGISTRY=${REGISTRY:-127.0.0.1:15443}
STACK_NAME=${STACK_NAME:-shirudo-end2end}
REPOSITORY=shirudo/pipeline-tree
TREE=oci://$REGISTRY/$REPOSITORY
TREE_ID=java-full
# The tree the service names at the end, and the service, at the port
# the config-assign image names.
NEXT=oci://$REGISTRY/shirudo/java-full-next
NEXT_ID=java-full-next
MOCK=$PWD/helper/tree-mock.py
PORT=15447
RUNTIME=/usr/local/bin/shirudo-runtime
STATE=/var/lib/shirudo/bpm/upatch-tree
INDEX=/run/shirudo-java/index
HELPER="sh /workspace/shirudo/testing/end2end/java_full_jvm.sh"
N=${TEST_JAVA_FULL_SHIELDS:-8}
M=${TEST_JAVA_FULL_JVMS:-2}

[ -n "${END2END_KEYS-}" ] && [ -n "${TEST_VM_HOST_BUNDLE-}" ] ||
	test_skip_all "end2end/host.sh runs it with END2END_SHARD=java"
KEYS=$END2END_KEYS
case $N in
''|*[!0-9]*) test_skip_all "TEST_JAVA_FULL_SHIELDS is not a number: $N" ;;
esac
case $M in
''|*[!0-9]*) test_skip_all "TEST_JAVA_FULL_JVMS is not a number: $M" ;;
esac
[ "$N" -ge 2 ] && [ "$N" -le 100 ] ||
	test_skip_all "TEST_JAVA_FULL_SHIELDS is $N, not 2 to 100"
[ "$M" -ge 1 ] && [ "$M" -le 16 ] ||
	test_skip_all "TEST_JAVA_FULL_JVMS is $M, not 1 to 16"
FIXTURES=$TEST_VM_HOST_BUNDLE/fixtures
# The shield one more than N, which the cancel case adds and deletes, and
# the two after it, whose deletes a killed sync starts.
EXTRA=$((N + 1))
STOP1=$((N + 2))
STOP2=$((N + 3))
UNASKED=/run/shirudo-java/unasked
# The shields deleted before the leave: half of them, at most eight.
DEL=$((N / 2))
[ "$DEL" -le 8 ] || DEL=8
for f in "$FIXTURES/java-agent.jar" "$FIXTURES/idle-shield.jar" \
	"$FIXTURES/java-many/$(printf %03d "$STOP2").jar" \
	"$TEST_VM_HOST_BUNDLE/verity/enroll-server.pem" \
	"$TEST_VM_HOST_BUNDLE/verity/config-assign.img"; do
	[ -s "$f" ] || test_skip_all "the bundle has no $f"
done
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the edge node is not up"
W=$(mktemp -d)
trap 'mock_stop || :; on edge "$HELPER stop" >/dev/null 2>&1 || :; rm -rf "$W"' EXIT
# The node mounts the checkout, and the bundle with it.
IDLE=/mnt/shirudo-src/${TEST_VM_HOST_BUNDLE#"$REPO"/}/fixtures/idle-shield.jar
JVMS=$(seq -f jvm%02g 1 "$M" | tr "\n" " ")
# The test build walks at most 4 operations past a node's cursor.
BATCH=4
echo 0 >"$W/seq"

# shield <n>: the name of the upatch of idle shield <n>, three digits.
shield() {
	echo "shirudo-test-java-full-$1"
}

# package <name> <jar>: the package $W/pkg/<name>-1.0.0.bee of the Java
# upatch <name>, the jar <jar>.
package() {
	mkdir -p "$W/pkg/$1" &&
	cp "$2" "$W/pkg/$1/$1.jar" &&
	printf '%s\n' '[package]' "name = \"$1\"" \
		'description = "An idle shield of t9128"' '' \
		'[[upatches]]' 'type = "java"' "source = \"$1.jar\"" '' \
		'[upatches.tree]' "id = \"$1\"" >"$W/pkg/$1/Beefile" &&
	(cd "$W/pkg" && "$S" bpm build "$1" --version 1.0.0 --keys-dir "$KEYS") \
		>/dev/null
}

# append <name> [<op> [<segment ops>]]: the operation <op>, add by
# default, of <name> on the tree, in the open segment unless it holds
# <segment ops> operations, 256 by default, which seals it. $W/seq counts
# the operations: a case runs in a subshell of its own.
append() {
	"$S" bpm tree append "$W/pkg/$1-1.0.0.bee" "$TREE" --keys-dir "$KEYS" \
		--tree-id "$TREE_ID" --segment-ops "${3:-256}" ${2:+--op "$2"} \
		>/dev/null &&
	echo $(($(cat "$W/seq") + 1)) >"$W/seq"
}

# sync_as <name>: one run of the sync unit, which has to reach the seq of
# $W/seq; what
# it logged goes to $W/<name>.log and how long it took, in seconds, to
# $W/<name>.time.
sync_as() {
	cursor=$(on edge "journalctl -q -n 0 --show-cursor" | sed -n "s/^-- cursor: //p") &&
	test -n "$cursor" &&
	start=$(date +%s.%N) &&
	unit_ok edge shirudo-bpm-tree-sync.service &&
	end=$(date +%s.%N) &&
	python3 -c 'import sys; print("%.1f" % (float(sys.argv[2]) - float(sys.argv[1])))' \
		"$start" "$end" >"$W/$1.time" &&
	on edge "journalctl -q -o cat --no-pager -u shirudo-bpm-tree-sync.service \
		--after-cursor='$cursor'" >"$W/$1.log" &&
	on edge cat "$STATE/state.json" >"$W/state.json" &&
	test "$(python3 -c "import json, sys
print(json.load(open(sys.argv[1]))[\"last_seq\"])" "$W/state.json")" = "$(cat "$W/seq")" ||
	{ cat "$W/$1.log" >&2; false; }
}

# The passes sync_as <name> logged, one line each.
passes() {
	grep -E "^upatch tree sync: [0-9]+ Java upatch(es)?: " "$W/$1.log" || :
}

# pass_of <name> <n> <m> [<k>]: sync_as <name> asked the JVMs once, for
# <n> Java upatches, and at least <m> JVMs were reached, as pass_line says.
pass_of() {
	passes "$1" >"$W/$1.passes" &&
	test "$(wc -l <"$W/$1.passes")" = 1 &&
	pass_line "$W/$1.passes" "$2" "$3" ${4:+"$4"} ||
	{ cat "$W/$1.log" >&2; false; }
}

# pass_line <file> <n> <m> [<k>]: the pass in <file> was for <n> Java
# upatches, and at least <m> JVMs applied the shields, took them from an
# attach or had them already, as after an add and a delete of one shield;
# with <k>, it left <k> JVMs alone that run no agent.
pass_line() {
	python3 - "$1" "$2" "$3" <<-'PY'
	import re, sys
	line = open(sys.argv[1]).read()
	m = re.match(r"upatch tree sync: (\d+) Java upatch(?:es)?: (\d+) running JVMs "
	             r"applied the Java shields, (\d+) took them from an attach, "
	             r"(\d+) had them, (\d+) not reached, (\d+) run no agent$", line)
	assert m, line
	pending, reached = int(m[1]), int(m[2]) + int(m[3]) + int(m[4])
	assert pending == int(sys.argv[2]), line
	assert reached >= int(sys.argv[3]), line
	if len(sys.argv) > 4:
	    assert int(m[6]) == int(sys.argv[4]), line
	PY
}

# Each JVM of $JVMS said "idle shield many-<n> <word>" for <n> from $1 to $2.
all_said() {
	for jvm in $JVMS; do
		on edge "$HELPER said $jvm $1 $2 $3" || return 1
	done
}

# The lines test_done is followed by: what the test timed. test-lib.sh
# keeps a case's output to itself.
note() {
	echo "# $*" >>"$W/notes"
}

test_expect_success 'the node has followed no tree, and the registry holds no tree' '
	on edge "[ ! -e $STATE/state.json ] && [ ! -e $INDEX ]" &&
	test "$(manifest_status "$REPOSITORY/manifests/stable")" = 404
'

test_expect_success 'the node trusts the CA and reaches the registry' '
	node_reach edge
'

test_expect_success "the operator builds java-agent and $N idle shields into packages" '
	package java-agent "$FIXTURES/java-agent.jar" &&
	for n in $(seq -f %03g 1 "$STOP2"); do
		package "$(shield "$n")" "$FIXTURES/java-many/$n.jar" || return 1
	done
'

test_expect_success "$M JVMs start without the agent, before the tree" '
	for jvm in $JVMS; do
		on edge "$HELPER start $jvm $IDLE" || return 1
	done &&
	for jvm in $JVMS; do
		on edge "$HELPER ready $jvm" || return 1
	done
'

test_expect_success 'a JVM started with -XX:-EnableDynamicAgentLoading runs' '
	on edge "$HELPER start nodyn $IDLE -XX:-EnableDynamicAgentLoading" &&
	on edge "$HELPER ready nodyn"
'

test_expect_success "the operator creates the tree with java-agent and the $N shields" '
	append java-agent &&
	for n in $(seq -f %03g 1 $((N - 1))); do
		append "$(shield "$n")" || return 1
	done &&
	append "$(shield "$(printf %03d "$N")")" "" 1 &&
	test "$(cat "$W/seq")" = $((N + 1))
'

test_expect_success "the node joins through the snapshot, asking the JVMs once for it and once for the segment" '
	sync_as join &&
	on edge "$HELPER alive $JVMS nodyn" >&2 &&
	passes join >"$W/join.passes" &&
	test "$(wc -l <"$W/join.passes")" = 2 &&
	sed -n 1p "$W/join.passes" >"$W/snapshot.passes" &&
	sed -n 2p "$W/join.passes" >"$W/segment.passes" &&
	pass_line "$W/snapshot.passes" "$N" "$M" &&
	pass_line "$W/segment.passes" 1 "$M" ||
	{ cat "$W/join.log" >&2; false; } &&
	on edge "grep -qF -- -javaagent:/run/shirudo-java/java-agent.jar= /run/environment.d/shirudo.conf" &&
	for n in $(seq -f %03g 1 "$N"); do
		on edge "grep -q \"^shield $(shield "$n") \" $INDEX" || return 1
	done &&
	note "java-agent and $N shields: the join took $(cat "$W/join.time") s, two passes"
'

test_expect_success "each of the $M JVMs installs the $N shields" '
	start=$(date +%s.%N) &&
	all_said 1 "$N" installed &&
	note "the JVMs said every shield installed $(python3 -c "import sys, time
print(\"%.1f\" % (time.time() - float(sys.argv[1])))" "$start") s after the join"
'

test_expect_success 'the JVM that refuses the agent installs no shield' '
	on edge "$HELPER none nodyn 1 $N installed" &&
	grep -q "^upatch tree sync: JVM [0-9]* keeps the Java shields it ran until it restarts: it refused the load" "$W/join.log" ||
	{ cat "$W/join.log" >&2; false; }
'

test_expect_success "a JVM started with the options of the node runs the $N shields" '
	on edge "set -a; . /run/environment.d/shirudo.conf; set +a;
		start=\$(date +%s%N);
		java -cp $IDLE shirudo.test.Sleep >/run/java-full/late.log 2>&1 &
		pid=\$!; i=0;
		until [ \"\$(grep -c \"^idle shield many-[0-9]* installed\$\" /run/java-full/late.log)\" -ge $N ]; do
			i=\$((i + 1)); [ \$i -lt 600 ] || { kill \$pid; exit 1; }; sleep 0.05;
		done;
		echo \$(( (\$(date +%s%N) - start) / 1000000 )) >/run/java-full/late.ms;
		kill \$pid" &&
	note "a JVM started with $N shields within $(on edge cat /run/java-full/late.ms) ms"
'

test_expect_success 'an add and a delete of one more shield in one sync: asked, never installed' '
	x=$(printf %03d "$EXTRA") &&
	append "$(shield "$x")" &&
	append "$(shield "$x")" delete &&
	sync_as cancel &&
	on edge "$HELPER alive $JVMS nodyn" >&2 &&
	pass_of cancel 2 "$M" &&
	! on edge "grep -q \"^shield $(shield "$x") \" $INDEX" &&
	for jvm in $JVMS; do
		on edge "$HELPER none $jvm $EXTRA $EXTRA installed" || return 1
	done
'

test_expect_success 'two more shields come in with a sync' '
	append "$(shield "$(printf %03d "$STOP1")")" &&
	append "$(shield "$(printf %03d "$STOP2")")" &&
	sync_as more &&
	pass_of more 2 "$M" &&
	all_said "$STOP1" "$STOP2" installed
'

test_expect_success 'a sync killed after the first of their two unloads leaves the JVMs unasked' '
	append "$(shield "$(printf %03d "$STOP1")")" delete &&
	append "$(shield "$(printf %03d "$STOP2")")" delete &&
	on edge "$HELPER kill-sync $(shield "$(printf %03d "$STOP1")")" &&
	on edge "test -e $UNASKED && test -e $INDEX" &&
	! on edge "grep -q \"^shield $(shield "$(printf %03d "$STOP1")") \" $INDEX" &&
	for jvm in $JVMS; do
		on edge "$HELPER none $jvm $STOP1 $STOP1 uninstalled" || return 1
	done
'

test_expect_success 'the next sync asks the JVMs for what the killed one left, then finishes' '
	sync_as repair &&
	on edge "$HELPER alive $JVMS nodyn" >&2 &&
	grep -E "^upatch tree sync: [^:]*: [0-9]+ running JVMs applied the Java shields" \
		"$W/repair.log" | sed -n 1p >"$W/repair.first" &&
	grep -q "^upatch tree sync: the Java shields: " "$W/repair.first" &&
	grep -q "^upatch unload: " "$W/repair.log" &&
	test "$(grep -n "^upatch tree sync: the Java shields: " "$W/repair.log" | cut -d: -f1)" -lt \
		"$(grep -n "^upatch unload: " "$W/repair.log" | sed -n 1p | cut -d: -f1)" &&
	! on edge "test -e $UNASKED" &&
	all_said "$STOP1" "$STOP2" uninstalled ||
	{ cat "$W/repair.log" >&2; false; }
'

# The adds of the cases above are loads, which ask every JVM: this one
# starts after them.
test_expect_success 'a JVM started without the agent, after the shields, runs none' '
	on edge "$HELPER start plain $IDLE" &&
	on edge "$HELPER ready plain" &&
	on edge "$HELPER plain plain"
'

test_expect_success "the first $DEL shields deleted, $BATCH at a time, one ask a sync" '
	n=1 && k=0 && total=0 &&
	while [ "$n" -le "$DEL" ]; do
		last=$((n + BATCH - 1)) &&
		{ [ "$last" -le "$DEL" ] || last=$DEL; } &&
		for i in $(seq -f %03g "$n" "$last"); do
			append "$(shield "$i")" delete || return 1
		done &&
		k=$((k + 1)) &&
		sync_as "delete-$k" &&
		on edge "$HELPER alive $JVMS nodyn plain" >&2 &&
		pass_of "delete-$k" $((last - n + 1)) "$M" 2 &&
		total=$(python3 -c "import sys; print(\"%.1f\" % (float(sys.argv[1]) + float(sys.argv[2])))" \
			"$total" "$(cat "$W/delete-$k.time")") &&
		n=$((last + 1)) || return 1
	done &&
	all_said 1 "$DEL" uninstalled &&
	test "$(on edge "grep -c \"^shield \" $INDEX")" = $((N - DEL)) &&
	note "$DEL deletes: $k syncs took $total s, one pass each"
'

# The other tree holds the package of the first shield, which the node
# loads after the leave without java-agent: no JVM is asked for it.
test_expect_success "the node leaves for another tree with java-agent and $((N - DEL)) shields, asking the JVMs once before java-agent goes" '
	"$S" bpm tree append "$W/pkg/$(shield 001)-1.0.0.bee" "$NEXT" \
		--keys-dir "$KEYS" --tree-id "$NEXT_ID" --accept-from "$TREE_ID" \
		>/dev/null &&
	echo 1 >"$W/seq" &&
	FIXTURES=$TEST_VM_HOST_BUNDLE/verity &&
	mock_start assign "$NEXT_ID" "$NEXT" &&
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-assign" &&
	sync_as leave &&
	on edge "$HELPER alive $JVMS nodyn" >&2 &&
	test "$(python3 -c "import json, sys
print(json.load(open(sys.argv[1]))[\"tree_id\"])" "$W/state.json")" = "$NEXT_ID" &&
	grep -E "^upatch tree leave: [0-9]+ Java upatch(es)?: " "$W/leave.log" >"$W/leave.passes" &&
	test "$(wc -l <"$W/leave.passes")" = 1 &&
	sed "s/^upatch tree leave: /upatch tree sync: /" "$W/leave.passes" >"$W/leave.pass" &&
	pass_line "$W/leave.pass" $((N - DEL)) "$M" 2 &&
	test -z "$(passes leave)" &&
	! on edge "test -e $INDEX" ||
	{ cat "$W/leave.log" >&2; false; } &&
	all_said $((DEL + 1)) "$N" uninstalled &&
	note "a leave of java-agent and $((N - DEL)) shields took $(cat "$W/leave.time") s, one pass"
'

test_expect_success 'the JVM that refuses the agent still runs, and ran no shield' '
	on edge "$HELPER none nodyn 1 $N installed" &&
	on edge "kill -0 \$(cat /run/java-full/nodyn.pid)"
'

test_expect_success 'the deletes and the leave left the JVM without the agent alone' '
	on edge "$HELPER plain plain" &&
	on edge "$HELPER none plain 1 $N installed"
'

[ ! -s "$W/notes" ] || cat "$W/notes"
test_done

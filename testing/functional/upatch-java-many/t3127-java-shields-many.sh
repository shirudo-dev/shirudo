#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3127 -- many Java shields in one java-agent, TEST_JAVA_SHIELDS of the
# bundle's, 8 unless set and at most one fewer than the upatches the test
# target holds: at that most, java-agent and the shields fill it, and the
# next shield is refused with upatches_full, the index and the JVMs as
# they were. With two JVMs running, one that the
# first load has take the agent and one started with it and without
# dynamic agent loads, the shields load one at a time and each JVM
# installs every one; a JVM started after the loads installs all of them
# at its start; then the shields unload one at a time and each JVM takes
# every one out. The test prints how long the loads, the start and the
# unloads took, and keeps the time of each load and unload in
# t3127-times.txt under SHIRUDO_TEST_RESULTS. In a VM of its own: each
# load and unload is one TPM extend, about 2.7 s in the test VM, so the
# default of 8 takes under a minute and the hundred about nine.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
MANY="$FIXTURES/java-many"
PREFIX=shirudo-test-java-many
SEALED=/run/shirudo-java/java-agent.jar
TIMES="${SHIRUDO_TEST_RESULTS:-/tmp}/t3127-times.txt"
WORK=$(mktemp -d)
JAR="$WORK/idle-shield.jar"
N=${TEST_JAVA_SHIELDS:-8}
PIDS=

[ -s "$FIXTURES/upatch-limit" ] || test_skip_all "missing fixture $FIXTURES/upatch-limit"
LIMIT=$(cat "$FIXTURES/upatch-limit")
case $N in
''|*[!0-9]*) test_skip_all "TEST_JAVA_SHIELDS is not a number: $N" ;;
esac
[ "$N" -ge 1 ] && [ "$N" -lt "$LIMIT" ] ||
	test_skip_all "TEST_JAVA_SHIELDS is $N; the target holds java-agent and 1 to $((LIMIT - 1)) shields"
# The shield past the cap, when the shields and java-agent reach it.
NEXT=
[ "$N" -ne $((LIMIT - 1)) ] || NEXT=$(printf %03d "$LIMIT")

for f in "$FIXTURES/java-agent.upatch" "$FIXTURES/java-agent.unload.upatch" \
	"$FIXTURES/idle-shield.jar"; do
	[ -s "$f" ] || test_skip_all "missing fixture $f"
done
for n in $(seq -f %03g 1 $N) $NEXT; do
	for f in "$MANY/$PREFIX-$n.upatch" "$MANY/$PREFIX-$n.unload.upatch"; do
		[ -s "$f" ] || test_skip_all "missing fixture $f"
	done
done
chmod 755 "$WORK"
cp "$FIXTURES/idle-shield.jar" "$JAR"
chmod 644 "$JAR"

restore() {
	for pid in $PIDS; do
		kill -9 "$pid" 2>/dev/null || true
	done
	for n in $(seq -f %03g 1 $N); do
		"$SHIRUDO_BIN" upatch unload "$MANY/$PREFIX-$n.unload.upatch" \
			>/dev/null 2>&1 || true
	done
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/java-agent.unload.upatch" \
		>/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap restore EXIT HUP INT TERM

# idle_jvm <var> <command>...: a JVM that sleeps, what it and its agent
# print in $WORK/<var>.log.
idle_jvm() {
	var=$1
	shift
	env -u JAVA_TOOL_OPTIONS -u JDK_JAVA_OPTIONS "$@" -cp "$JAR" shirudo.test.Sleep \
		>"$WORK/$var.log" 2>&1 &
	eval "$var=$!"
	PIDS="$PIDS $!"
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

index_digest() {
	sha256sum /run/shirudo-java/index | cut -d' ' -f1
}

now_ms() {
	echo $(($(date +%s%N) / 1000000))
}

# shields <var> <installed|uninstalled>: how many of the N shields
# JVM <var> said it installed or took out.
shields() {
	grep -cE "^idle shield many-[0-9]{3} $2\$" "$WORK/$1.log" || true
}

all_shields() {
	[ "$(shields "$1" "$2")" = $N ]
}

# timed <op> <file>: the upatch command <op> on <file>, its time in
# milliseconds appended to $WORK/<op>s.
timed() {
	start=$(now_ms) &&
	"$SHIRUDO_BIN" upatch "$1" "$2" >/dev/null 2>"$WORK/$1.err" &&
	echo "$(basename "$2" .upatch) $(($(now_ms) - start))" >>"$WORK/$1s" ||
	{ tail -n 4 "$WORK/$1.err" >&2; return 1; }
}

# summary <file>: the count, the total and the spread of its times, and
# the mean of the first and the last ten, or of each half when there are
# fewer than twenty.
summary() {
	python3 -c '
import statistics, sys
ms = [int(l.split()[1]) for l in open(sys.argv[1])]
k = max(1, min(10, len(ms) // 2))
print("%d took %.1f s: min %d ms, median %d ms, max %d ms, "
      "first %d %d ms, last %d %d ms on average" % (
      len(ms), sum(ms) / 1000, min(ms), statistics.median(ms), max(ms),
      k, statistics.mean(ms[:k]), k, statistics.mean(ms[-k:])))' "$1"
}

idle_jvm ROOT java

test_expect_success 'java-agent loads' '
	eventually catches_quit "$ROOT" &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/java-agent.upatch" --no-java-attach \
		>/dev/null 2>&1
'

idle_jvm NODYN java -XX:-EnableDynamicAgentLoading \
	"-javaagent:$SEALED=2:shirudo.agent=$(index_digest)"

test_expect_success 'a JVM starts with the agent' '
	eventually grep -qx "shirudo agent: started from /run/shirudo-java" \
		"$WORK/NODYN.log" &&
	eventually catches_quit "$NODYN"
'

test_expect_success 'the shields load one at a time' '
	for n in $(seq -f %03g 1 $N); do
		timed load "$MANY/$PREFIX-$n.upatch" || return 1
	done &&
	[ "$(grep -c "^shield " /run/shirudo-java/index)" = $N ]
'
[ ! -s "$WORK/loads" ] || echo "# $(summary "$WORK/loads") to load"

test_expect_success 'both running JVMs install every shield' '
	eventually all_shields ROOT installed &&
	eventually all_shields NODYN installed
'

[ -z "$NEXT" ] ||
test_expect_success "the target is full: shield $NEXT is refused, the index and the JVMs as they were" '
	before=$(index_digest) &&
	! "$SHIRUDO_BIN" upatch load "$MANY/$PREFIX-$NEXT.upatch" >/dev/null 2>"$WORK/full.err" &&
	grep -q "upatches are loaded, the most a target holds; refused" "$WORK/full.err" &&
	[ ! -e "/var/lib/shirudo/upatches/$PREFIX-$NEXT.upatch" ] &&
	[ "$(index_digest)" = "$before" ] &&
	sleep 3 &&
	! grep -q "^idle shield many-$NEXT " "$WORK/ROOT.log" "$WORK/NODYN.log" ||
	{ cat "$WORK/full.err" >&2; false; }
'

start=$(now_ms)
idle_jvm LATE java "-javaagent:$SEALED=2:shirudo.agent=$(index_digest)"

test_expect_success 'a JVM started after the loads installs every shield at its start' '
	eventually all_shields LATE installed &&
	echo $(($(now_ms) - start)) >"$WORK/start" &&
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" &&
	[ "$(report_field status <"$WORK/status.json")" = ok ]
'
[ ! -s "$WORK/start" ] ||
	echo "# a JVM started with $N shields within $(cat "$WORK/start") ms"

test_expect_success 'the shields unload one at a time' '
	for n in $(seq -f %03g 1 $N); do
		timed unload "$MANY/$PREFIX-$n.unload.upatch" || return 1
	done &&
	[ "$(grep -c "^shield " /run/shirudo-java/index)" = 0 ]
'
[ ! -s "$WORK/unloads" ] || echo "# $(summary "$WORK/unloads") to unload"

test_expect_success 'every running JVM takes every shield out' '
	eventually all_shields ROOT uninstalled &&
	eventually all_shields NODYN uninstalled &&
	eventually all_shields LATE uninstalled
'

{
	sed 's/^/load /' "$WORK/loads" 2>/dev/null
	sed 's/^/unload /' "$WORK/unloads" 2>/dev/null
} >"$TIMES" || true

test_done

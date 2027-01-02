#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3124 -- a load with --no-java-attach asks no JVM already running, and an
# unload refuses the option. Without it a Java load or unload writes the
# index's digest to /run/shirudo-java/apply and has the JVMs already
# running load java-agent again, which applies the index of shields as it
# is then: one of root's and one of another user's take the shield a load
# adds, one started without the attach mechanism is reported as not
# reached and keeps running, one that handles no SIGQUIT is not signalled
# and keeps running, as does a process that is no JVM, and no trigger file
# is left in /tmp. A JVM started with the agent and without dynamic agent
# loads takes the shield from apply. A JVM whose agent applied the index
# there is not asked again. Once a JVM runs the agent, an unload takes the
# shield out of it and leaves a JVM that runs no agent without one, a load
# of another payload of it installs that one in it, and a load of another release of java-agent replaces the agent in
# it, each through apply and without an attach. A shield loaded with
# --no-java-attach stays out of the JVMs that ran before its load when other
# shields load and unload, and reaches a JVM started after it, with the
# agent or by an attach; loaded again without the option it reaches them
# all. A JVM started with options of another version starts without the
# agent. A load that cannot write the index, as one killed after its
# measurement does not, leaves the change to the next command: the unload
# of another shield then asks every JVM, one that runs no agent too.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"
command -v setpriv >/dev/null 2>&1 || test_skip_all "no setpriv"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
SHIELD=shirudo-test-java-watch
OTHER_SHIELD=$SHIELD-other
SEALED=/run/shirudo-java/java-agent.jar
WORK=$(mktemp -d)
JAR="$WORK/idle-shield.jar"
PIDS=

for f in "$FIXTURES/$SHIELD.upatch" "$FIXTURES/$SHIELD.unload.upatch" \
	"$FIXTURES/$SHIELD-next.upatch" "$FIXTURES/$SHIELD-next.unload.upatch" \
	"$FIXTURES/$OTHER_SHIELD.upatch" "$FIXTURES/$OTHER_SHIELD.unload.upatch" \
	"$FIXTURES/java-agent.upatch" "$FIXTURES/java-agent.unload.upatch" \
	"$FIXTURES/java-agent-next.upatch" "$FIXTURES/java-agent-next.unload.upatch" \
	"$FIXTURES/idle-shield.jar"; do
	[ -s "$f" ] || test_skip_all "missing fixture $f"
done
chmod 755 "$WORK"
cp "$FIXTURES/idle-shield.jar" "$JAR"
chmod 644 "$JAR"

FILLER=/run/t3124-filler

restore() {
	rm -f "$FILLER"
	for pid in $PIDS; do
		kill -9 "$pid" 2>/dev/null || true
	done
	for u in "$SHIELD" "$SHIELD-next" "$OTHER_SHIELD" java-agent java-agent-next; do
		"$SHIRUDO_BIN" upatch unload "$FIXTURES/$u.unload.upatch" >/dev/null 2>&1 || true
	done
	rm -rf "$WORK"
}
trap restore EXIT HUP INT TERM

# start <var> <command>...: run it without Java options from the
# environment, and keep its pid in <var>.
start() {
	var=$1
	shift
	env -u JAVA_TOOL_OPTIONS -u JDK_JAVA_OPTIONS "$@" >/dev/null 2>&1 &
	eval "$var=$!"
	PIDS="$PIDS $!"
}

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

is_jvm() {
	grep -q libjvm.so "/proc/$1/maps"
}

alive() {
	kill -0 "$1" 2>/dev/null
}

# attach_count <report> <key>: a count of the report's java_attach.
attach_count() {
	python3 -c '
import json, sys
print(json.load(open(sys.argv[1]))["java_attach"][sys.argv[2]])' "$1" "$2"
}

# count <text> <var>: how many lines of $WORK/<var>.log are <text>.
count() {
	grep -cxF "$1" "$WORK/$2.log" || true
}

# taken <report>: how many JVMs run the index after the load, by an attach or not.
taken() {
	printf '%s\n' "$(($(attach_count "$1" attached) + $(attach_count "$1" applied) +
		$(attach_count "$1" present)))"
}

index_digest() {
	sha256sum /run/shirudo-java/index | cut -d' ' -f1
}

# The digest in apply is the index's.
announced() {
	[ "$(cat /run/shirudo-java/apply)" = "$(index_digest)" ]
}

# dynamic <var>: how many times JVM <var> printed that it loaded an agent dynamically.
dynamic() {
	grep -c "A Java agent has been loaded dynamically" "$WORK/$1.log" || true
}

idle_jvm ROOT java
idle_jvm OTHER setpriv --reuid=65534 --regid=65534 --clear-groups java
idle_jvm DISABLED java -XX:+DisableAttachMechanism
idle_jvm UNSIGNALLED java -Xrs
start NOJVM sleep 600

test_expect_success 'the JVMs run before the Java upatches load' '
	eventually catches_quit "$ROOT" &&
	eventually catches_quit "$OTHER" &&
	eventually catches_quit "$DISABLED" &&
	eventually is_jvm "$UNSIGNALLED" &&
	sleep 2 &&
	! catches_quit "$UNSIGNALLED"
'

# The JVMs that start take the agent from the options file all the same.
test_expect_success 'a load with --no-java-attach asks no JVM already running' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/java-agent.upatch" --no-java-attach \
		--report="$WORK/quiet.json" >/dev/null 2>"$WORK/quiet.err" &&
	python3 -c "
import json, sys
r = json.load(open(sys.argv[1]))
assert r[\"result\"] == \"ok\" and \"java_attach\" not in r, r
" "$WORK/quiet.json" &&
	grep -q "java-agent: --no-java-attach was given" "$WORK/quiet.err" &&
	! grep -q "running JVM" "$WORK/quiet.err" &&
	grep -qF -- "-javaagent:$SEALED=" /run/environment.d/shirudo.conf &&
	sleep 2 &&
	! grep -q "shirudo agent" "$WORK/ROOT.log" &&
	! grep -q "shirudo agent" "$WORK/OTHER.log"
'

# A JVM started with the agent that refuses an agent loaded later, as a
# later JDK release is to by default, takes a change only from apply.
idle_jvm NODYN java -XX:-EnableDynamicAgentLoading \
	"-javaagent:$SEALED=2:shirudo.agent=$(index_digest)"

test_expect_success 'a JVM starts with the agent before the shield loads' '
	eventually grep -qx "shirudo agent: started from /run/shirudo-java" "$WORK/NODYN.log" &&
	eventually catches_quit "$NODYN" &&
	[ ! -e /run/shirudo-java/apply ]
'

test_expect_success 'an unload takes no --no-java-attach' '
	{ "$SHIRUDO_BIN" upatch unload --no-java-attach \
		"$FIXTURES/java-agent.unload.upatch" 2>"$WORK/usage.err"; test $? -eq 2; } &&
	grep -q "unknown option .--no-java-attach." "$WORK/usage.err"
'

test_expect_success 'the load of a shield reports the JVMs it reached and the one it did not' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$SHIELD.upatch" \
		--report="$WORK/report.json" >/dev/null 2>"$WORK/load.err" &&
	[ "$(attach_count "$WORK/report.json" attached)" -ge 2 ] &&
	[ "$(attach_count "$WORK/report.json" unreached)" -ge 1 ] &&
	grep -q "running JVM $ROOT runs the Java shields loaded\$" "$WORK/load.err" &&
	grep -q "running JVM $OTHER runs the Java shields loaded\$" "$WORK/load.err" &&
	grep -q "JVM $DISABLED keeps the Java shields it ran until it restarts" "$WORK/load.err" &&
	[ "$(count "idle shield 1 installed" ROOT)" = 1 ] &&
	[ "$(count "idle shield 1 installed" OTHER)" = 1 ] &&
	announced
'

# The JVM's agent may have applied the index before the load asked it.
test_expect_success 'the JVM that refuses a dynamic load takes the shield from apply' '
	[ "$(taken "$WORK/report.json")" -ge 3 ] &&
	! grep -q "JVM $NODYN keeps" "$WORK/load.err" &&
	[ "$(count "idle shield 1 installed" NODYN)" = 1 ] &&
	[ "$(dynamic NODYN)" = 0 ]
'

# A JVM started with -Xrs has no handler for SIGQUIT, which would end it.
# A current one opens its listener when it starts and takes the agent; an
# older one is not reached.
test_expect_success 'what was not signalled or not reached keeps running' '
	alive "$DISABLED" &&
	alive "$UNSIGNALLED" &&
	grep -q "JVM $UNSIGNALLED" "$WORK/load.err" &&
	alive "$NOJVM" &&
	! grep -q "JVM $NOJVM" "$WORK/load.err"
'

test_expect_success 'no trigger file stays in /tmp' '
	[ -z "$(ls -A /tmp | grep "^\.attach_pid")" ]
'

# The load with --no-java-attach reaches no JVM, and the unload brings the
# index back to the one the JVMs applied.
# The load with --no-java-attach reaches no JVM and leaves apply as it
# was, and the unload brings the index back to the one the JVMs applied.
test_expect_success 'a JVM whose agent applied the index is not asked again' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$OTHER_SHIELD.upatch" --no-java-attach \
		>/dev/null 2>&1 &&
	! announced &&
	sleep 3 &&
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$OTHER_SHIELD.unload.upatch" \
		--report="$WORK/again.json" >/dev/null 2>"$WORK/again.err" &&
	[ "$(attach_count "$WORK/again.json" present)" -ge 3 ] &&
	[ "$(attach_count "$WORK/again.json" attached)" = 0 ] &&
	[ "$(attach_count "$WORK/again.json" applied)" = 0 ] &&
	! grep -qE "running JVM [0-9]+ " "$WORK/again.err" &&
	[ "$(count "idle shield 1 installed" ROOT)" = 1 ] &&
	[ "$(count "idle shield 1 installed" NODYN)" = 1 ]
'

# A JVM started without the agent's options runs no shield.
idle_jvm PLAIN java

# Every JVM that runs the agent applies the index from apply: none is
# asked to load the agent again, and the JVM without it is not asked to
# load it.
test_expect_success 'an unload takes the shield out of the running JVMs' '
	eventually catches_quit "$PLAIN" &&
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$SHIELD.unload.upatch" \
		--report="$WORK/unload.json" >/dev/null 2>&1 &&
	[ "$(attach_count "$WORK/unload.json" attached)" = 0 ] &&
	[ "$(taken "$WORK/unload.json")" -ge 3 ] &&
	[ "$(attach_count "$WORK/unload.json" no_agent)" -ge 1 ] &&
	[ "$(count "idle shield 1 uninstalled" ROOT)" = 1 ] &&
	[ "$(count "idle shield 1 uninstalled" OTHER)" = 1 ] &&
	[ "$(count "idle shield 1 uninstalled" NODYN)" = 1 ] &&
	alive "$PLAIN" &&
	[ "$(dynamic PLAIN)" = 0 ] &&
	! grep -q "shirudo agent" "$WORK/PLAIN.log"
'

# A load would bring it the agent.
kill "$PLAIN" 2>/dev/null || true
wait "$PLAIN" 2>/dev/null || true

test_expect_success 'a load of another payload of the shield installs it in the running JVMs' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$SHIELD-next.upatch" \
		--report="$WORK/next.json" >/dev/null 2>&1 &&
	[ "$(attach_count "$WORK/next.json" attached)" = 0 ] &&
	[ "$(taken "$WORK/next.json")" -ge 3 ] &&
	[ "$(count "idle shield 2 installed" ROOT)" = 1 ] &&
	[ "$(count "idle shield 2 installed" OTHER)" = 1 ] &&
	[ "$(count "idle shield 2 installed" NODYN)" = 1 ] &&
	alive "$ROOT" &&
	alive "$OTHER"
'

# The agent in a running JVM finds the index gone with java-agent and
# takes its shields out; the next release applies the index in its place.
shield_out() {
	[ "$(count "idle shield 2 uninstalled" "$1")" = 1 ]
}

test_expect_success 'another release of java-agent replaces the agent in the running JVMs' '
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/java-agent.unload.upatch" \
		>/dev/null 2>"$WORK/agent-unload.err" &&
	grep -q "java-agent: the running JVMs take out the Java shields they run" \
		"$WORK/agent-unload.err" &&
	[ ! -e /run/environment.d/shirudo.conf ] &&
	[ ! -e /run/shirudo-java/apply ] &&
	eventually shield_out ROOT &&
	eventually shield_out OTHER &&
	eventually shield_out NODYN &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/java-agent-next.upatch" \
		--report="$WORK/agent.json" >/dev/null 2>&1 &&
	[ "$(attach_count "$WORK/agent.json" attached)" = 0 ] &&
	[ "$(taken "$WORK/agent.json")" -ge 3 ] &&
	announced &&
	[ "$(grep -c "^shirudo agent: started from /run/shirudo-java\$" "$WORK/ROOT.log")" = 2 ] &&
	[ "$(grep -c "^shirudo agent: started from /run/shirudo-java\$" "$WORK/NODYN.log")" = 2 ] &&
	[ "$(count "idle shield 2 uninstalled" ROOT)" = 1 ] &&
	[ "$(count "idle shield 2 installed" ROOT)" = 2 ] &&
	alive "$ROOT"
'

# Only the first load, which had the JVM take the agent, loaded it dynamically.
test_expect_success 'a JVM that runs the agent takes no dynamic load after its first' '
	[ "$(dynamic ROOT)" = 1 ] &&
	[ "$(dynamic OTHER)" = 1 ] &&
	[ "$(dynamic NODYN)" = 0 ]
'

# held_back <var>: the JVM's agent said that it leaves the other shield out.
held_back() {
	grep -qxF "shirudo agent: held back: $OTHER_SHIELD: this JVM started before its load" \
		"$WORK/$1.log"
}

java_held() {
	"$SHIRUDO_BIN" status --json 2>/dev/null | python3 -c '
import json, sys
print(" ".join(json.load(sys.stdin)["java_shields"]["held"]))'
}

test_expect_success 'a shield loaded with --no-java-attach is held back from the running JVMs' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$OTHER_SHIELD.upatch" --no-java-attach \
		>/dev/null 2>"$WORK/hold.err" &&
	grep -q "$OTHER_SHIELD: --no-java-attach was given; JVMs already running do not take the shield until they restart" \
		"$WORK/hold.err" &&
	! announced &&
	grep -qE "^shield $OTHER_SHIELD [0-9a-f]{64} [1-9][0-9]*\$" /run/shirudo-java/index &&
	[ "$(java_held)" = "$OTHER_SHIELD" ] &&
	"$SHIRUDO_BIN" status 2>/dev/null | grep -qx "  Held back:             $OTHER_SHIELD"
'

# One JVM started after that load with the agent, and one without it.
idle_jvm LATE java "-javaagent:$SEALED=2:shirudo.agent=$(index_digest)"
idle_jvm LATE_PLAIN java

test_expect_success 'a JVM that starts with the agent after the load runs the held shield' '
	eventually grep -qx "idle shield 1 installed" "$WORK/LATE.log" &&
	eventually catches_quit "$LATE" &&
	eventually catches_quit "$LATE_PLAIN"
'

# Both other changes have the running JVMs apply the index that names it.
test_expect_success 'other loads and unloads leave the held shield out of the JVMs that ran before' '
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$SHIELD-next.unload.upatch" >/dev/null 2>&1 &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$SHIELD-next.upatch" >/dev/null 2>&1 &&
	announced &&
	[ "$(count "idle shield 2 installed" ROOT)" = 3 ] &&
	[ "$(count "idle shield 2 installed" NODYN)" = 3 ] &&
	held_back ROOT &&
	held_back OTHER &&
	held_back NODYN &&
	[ "$(count "idle shield 1 installed" ROOT)" = 1 ] &&
	[ "$(count "idle shield 1 installed" OTHER)" = 1 ] &&
	[ "$(count "idle shield 1 installed" NODYN)" = 1 ] &&
	[ "$(java_held)" = "$OTHER_SHIELD" ]
'

test_expect_success 'that load brings the held shield to a JVM started after its load' '
	[ "$(count "idle shield 1 installed" LATE)" = 1 ] &&
	[ "$(count "idle shield 1 uninstalled" LATE)" = 0 ] &&
	[ "$(count "idle shield 1 installed" LATE_PLAIN)" = 1 ] &&
	! held_back LATE &&
	! held_back LATE_PLAIN
'

test_expect_success 'the shield loaded again without the option reaches every JVM' '
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$OTHER_SHIELD.unload.upatch" >/dev/null 2>&1 &&
	[ ! -e "/run/shirudo-java/$OTHER_SHIELD.held" ] &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$OTHER_SHIELD.upatch" >/dev/null 2>&1 &&
	[ -z "$(java_held)" ] &&
	[ "$(count "idle shield 1 installed" ROOT)" = 2 ] &&
	[ "$(count "idle shield 1 installed" NODYN)" = 2 ] &&
	[ "$(count "idle shield 1 installed" LATE)" = 2 ]
'

# The options start with their version. An agent handed one it does not
# know leaves the JVM without shields, and without the property.
idle_jvm FUTURE java "-javaagent:$SEALED=1:shirudo.agent.x=00"

test_expect_success 'a JVM started with options of another version starts without the agent' '
	eventually grep -qF \
		"options are not of Shirudo-Agent-Version 2: 1:shirudo.agent.x=00" \
		"$WORK/FUTURE.log" &&
	eventually catches_quit "$FUTURE" &&
	! grep -q "installed" "$WORK/FUTURE.log"
'

# fill_run <bytes>: leave the pages of /run free that a file of <bytes> takes.
fill_run() {
	fallocate -l "$(python3 -c '
import os, sys
fs = os.statvfs("/run")
print((fs.f_bfree - -(-int(sys.argv[1]) // fs.f_frsize)) * fs.f_frsize)' "$1")" "$FILLER"
}

# The jar fits, and the mark that comes before the index does not.
test_expect_success 'a load that cannot write the index is measured and leaves no mark' '
	jar_len=$(stat -c %s "/run/shirudo-java/$OTHER_SHIELD.jar") &&
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$OTHER_SHIELD.unload.upatch" >/dev/null 2>&1 &&
	fill_run "$jar_len" &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$OTHER_SHIELD.upatch" >/dev/null 2>"$WORK/full.err" &&
	rm "$FILLER" &&
	grep -q "cannot update /run/environment.d/shirudo.conf: No space left on device" \
		"$WORK/full.err" &&
	! grep -q "^shield $OTHER_SHIELD " /run/shirudo-java/index &&
	[ ! -e /run/shirudo-java/unasked ] ||
	{ cat "$WORK/full.err" >&2; false; }
'

idle_jvm BARE java

test_expect_success 'the unload of another shield brings that load to a JVM without the agent' '
	eventually catches_quit "$BARE" &&
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$SHIELD-next.unload.upatch" \
		--report="$WORK/caught.json" >/dev/null 2>"$WORK/caught.err" &&
	grep -q "^shield $OTHER_SHIELD " /run/shirudo-java/index &&
	[ "$(attach_count "$WORK/caught.json" no_agent)" = 0 ] &&
	[ "$(attach_count "$WORK/caught.json" attached)" -ge 1 ] &&
	[ "$(count "idle shield 1 installed" BARE)" = 1 ] &&
	[ ! -e /run/shirudo-java/unasked ] ||
	{ cat "$WORK/caught.err" "$WORK/BARE.log" >&2; false; }
'

test_done

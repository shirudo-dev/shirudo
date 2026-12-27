#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatches/java-agent/test/run-tests.sh -- test the shirudo Java agent in
# JVMs on this host, without shirudo: a directory stands in for
# /run/shirudo-java with the agent jar, a test shield and the index, and
# the JDK's attach stands in for shirudo's.
#
#   upatches/java-agent/test/run-tests.sh
#
# Builds the agent with build.sh --jar-only first. Needs a JDK of release
# 24 or newer, for the Class-File API the test shield uses.
#
#   JAVA_HOME  the JDK to run. Default: the one javac on PATH belongs to
#
# Exit status: 0 when every case passes, 1 when one fails, 2 when the
# test cannot run.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
pkg=$(dirname "$here")
if [ -n "${JAVA_HOME:-}" ]; then
	bin=$JAVA_HOME/bin/
else
	bin=
fi
pass=0
nfail=0
work=
pids=

cleanup() {
	for p in $pids; do
		kill "$p" 2>/dev/null || true
	done
	[ -z "$work" ] || rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d)

die() {
	printf 'run-tests: %s\n' "$*" >&2
	exit 2
}

ok() {
	pass=$((pass + 1))
	printf 'ok - %s\n' "$1"
}

fail() {
	nfail=$((nfail + 1))
	printf 'not ok - %s\n' "$1"
}

check() {
	if [ "$2" = "$3" ]; then
		ok "$1"
	else
		fail "$1: got '$2', want '$3'"
	fi
}

command -v "${bin}javac" >/dev/null || die "no javac; install a JDK of release 24 or newer"
"$pkg/build.sh" --jar-only >/dev/null || die "the agent does not build"

# The test shield, the application, the attach driver and a second agent.
mkdir -p "$work/shield" "$work/app" "$work/driver" "$work/unit" "$work/run"
"${bin}javac" -d "$work/app" "$here"/app/com/test/*.java
"${bin}javac" -cp "$pkg/target/classes:$pkg/target/hooks" -d "$work/shield" \
	"$here/shield/com/test/shield/Upper.java"
"${bin}javac" -d "$work/driver" "$here"/driver/com/test/*.java
printf 'Agent-Class: com.test.Retransformer\nCan-Retransform-Classes: true\n' >"$work/second.mf"
"${bin}jar" cfm "$work/second.jar" "$work/second.mf" -C "$work/driver" com/test/Retransformer.class
"${bin}javac" -cp "$pkg/target/classes" -d "$work/unit" \
	"$here/unit/com/shirudo/agent/impl/AffectsCheck.java" \
	"$here/unit/com/shirudo/agent/impl/ReadersFuzz.java"
"${bin}javac" -cp "$pkg/target/hooks" -d "$work/unit" \
	"$here/unit/com/shirudo/agent/hooks/HooksCheck.java"
printf 'Manifest-Version: 1.0\nShirudo-Agent-Version: 2\nShirudo-Shield-Class: com.test.shield.Upper\n' \
	>"$work/shield.mf"
"${bin}jar" cfm "$work/upper.jar" "$work/shield.mf" -C "$work/shield" .
run=$work/run
cp "$pkg/java-agent.jar" "$run/java-agent.jar"

payload_a=$(printf a | sha256sum | cut -d' ' -f1)
payload_b=$(printf b | sha256sum | cut -d' ' -f1)

# The index naming the shields given, as name:payload or name:payload:held,
# with the agent; its digest on stdout.
index() {
	{
		printf 'shirudo-java-index 1\nagent %s\n' "$payload_a"
		for s in "$@"; do
			printf 'shield %s\n' "$s" | tr ':' ' '
		done
	} >"$run/index.tmp"
	mv "$run/index.tmp" "$run/index"
	sha256sum "$run/index" | cut -d' ' -f1
}

# Installs a shield jar under name, as a new file, as shirudo does.
place() {
	cp "$work/upper.jar" "$run/$1.jar.tmp"
	mv "$run/$1.jar.tmp" "$run/$1.jar"
}

# Starts the application as JVM <tag> with the JVM options given, its
# stdin a FIFO the caller opens; its PID in $jvm_pid.
start() {
	tag=$1
	shift
	mkfifo "$work/$tag.in"
	"${bin}java" "$@" -cp "$work/app" com.test.App <"$work/$tag.in" \
		>"$work/$tag.out" 2>"$work/$tag.err" &
	jvm_pid=$!
	pids="$pids $jvm_pid"
}

# Waits for JVM <tag> to say it is ready: 0 once it has, 1 when it exits first.
ready() {
	i=0
	while ! grep -qx ready "$work/$1.out"; do
		kill -0 "$2" 2>/dev/null || return 1
		i=$((i + 1))
		[ "$i" -lt 300 ] || return 1
		sleep 0.1
	done
}

# The answer of JVM <tag> on descriptor <fd> to a command.
ask() {
	n=$(wc -l <"$work/$1.out")
	printf '%s\n' "$3" >&"$2"
	i=0
	while [ "$(wc -l <"$work/$1.out")" -le "$n" ]; do
		i=$((i + 1))
		[ "$i" -lt 100 ] || { printf 'timeout\n'; return; }
		sleep 0.1
	done
	sed -n "$((n + 1))p" "$work/$1.out"
}

attach() {
	"${bin}java" -cp "$work/driver" com.test.Attach "$1" "$run/java-agent.jar" \
		"2:shirudo.agent=$2" 2>>"$work/attach.err"
}

# Has another agent retransform the class the shield rewrites in the JVM of
# <pid>. The JVM starts from the class as it was loaded, so the shield has to
# rewrite it again.
retransform() {
	"${bin}java" -cp "$work/driver" com.test.Attach "$1" "$work/second.jar" com.test.Greeter \
		2>>"$work/attach.err"
}

place upper
digest=$(index "upper:$payload_b")

# JVM one starts with the agent, as JAVA_TOOL_OPTIONS starts it.
start one -javaagent:"$run/java-agent.jar=2:shirudo.agent=$digest"
one=$jvm_pid
exec 3>"$work/one.in"
ready one "$one" || die "JVM one did not start: $(cat "$work/one.err")"
check "the shield rewrites the class at the start" "$(ask one 3 greet)" "shielded:hello"
check "the agent sets the index digest" "$(ask one 3 'prop shirudo.agent')" "$digest"
check "the agent sets the shield's payload" "$(ask one 3 'prop shirudo.agent.upper')" "$payload_b"
check "application code gets no capability and cannot rebind a slot" \
	"$(ask one 3 steal)" "claim=null bind=SecurityException"

# The shield rewrote the class as it loaded.
retransform "$one" && ok "another agent retransforms the class" ||
	fail "another agent retransforms the class"
check "the shield's change is still there" "$(ask one 3 greet)" "shielded:hello"

# An index without the shield takes it out of the running JVM.
digest=$(index)
attach "$one" "$digest" && ok "an attach applies an index without the shield" ||
	fail "an attach applies an index without the shield"
check "the class is back as it was" "$(ask one 3 greet)" "hello"
check "the shield's property goes" "$(ask one 3 'prop shirudo.agent.upper')" "null"

# The shield again, under another name.
place guard
digest=$(index "guard:$payload_b")
attach "$one" "$digest" && ok "an attach installs a shield into a running JVM" ||
	fail "an attach installs a shield into a running JVM"
check "the shield runs after the attach" "$(ask one 3 greet)" "shielded:hello"

# A new agent jar: the stub starts the new implementation, which installs
# the shields again. Its JarBytes prints a line when used: the implementation
# reads the shields with the copy in its own jar, not with the older stub's.
mkdir -p "$work/stage"
(cd "$work/stage" && "${bin}jar" xf "$run/java-agent.jar" && printf 'next\n' >marker)
sed 's/^	private JarBytes() {$/	static { System.err.println("JarBytes of the next agent"); }\n&/' \
	"$pkg/src/com/shirudo/agent/JarBytes.java" >"$work/JarBytes.java"
"${bin}javac" --release 8 -Xlint:-options -d "$work/stage" "$work/JarBytes.java"
"${bin}jar" cfm "$run/java-agent.jar.tmp" "$work/stage/META-INF/MANIFEST.MF" -C "$work/stage" .
mv "$run/java-agent.jar.tmp" "$run/java-agent.jar"
attach "$one" "$digest" && ok "an attach with a replaced agent jar succeeds" ||
	fail "an attach with a replaced agent jar succeeds"
check "the shield runs under the new implementation" "$(ask one 3 greet)" "shielded:hello"
check "the new implementation started once more" \
	"$(grep -c 'shirudo agent: started' "$work/one.err")" "2"
check "it reads the shields with its own JarBytes, not the running stub's" \
	"$(grep -cx 'JarBytes of the next agent' "$work/one.err")" "1"
check "the application still gets no capability" "$(ask one 3 steal)" \
	"claim=null bind=SecurityException"

# JVM two runs before any agent, and gets it by an attach alone.
start two
two=$jvm_pid
exec 4>"$work/two.in"
ready two "$two" || die "JVM two did not start: $(cat "$work/two.err")"
check "a JVM without the agent runs the class as it is" "$(ask two 4 greet)" "hello"
attach "$two" "$digest" && ok "an attach starts the agent in a running JVM" ||
	fail "an attach starts the agent in a running JVM"
check "the shield runs after the first attach" "$(ask two 4 greet)" "shielded:hello"

# Here the shield retransformed a class already loaded, as java-base64 does.
retransform "$two" && ok "another agent retransforms the class after the attach" ||
	fail "another agent retransforms the class after the attach"
check "the shield's change is still there after the attach" "$(ask two 4 greet)" "shielded:hello"

# A shield that fails: the attach fails, the other shield stays, the digest goes.
place fails
digest=$(index "fails:$payload_b" "guard:$payload_b")
if attach "$two" "$digest"; then
	fail "an attach whose shield fails to install fails"
else
	ok "an attach whose shield fails to install fails"
fi
check "the other shield still runs" "$(ask two 4 greet)" "shielded:hello"
check "the digest goes while a shield fails" "$(ask two 4 'prop shirudo.agent')" "null"

# JVM three: a shield fails at the start, and the JVM starts without it.
start three -javaagent:"$run/java-agent.jar=2:shirudo.agent=$digest"
three=$jvm_pid
exec 5>"$work/three.in"
ready three "$three" || die "JVM three did not start: $(cat "$work/three.err")"
check "a JVM whose shield fails at the start still starts" "$(ask three 5 greet)" "shielded:hello"
check "the digest stays unset while a shield fails" "$(ask three 5 'prop shirudo.agent')" "null"
check "the failed shield has no property" "$(ask three 5 'prop shirudo.agent.fails')" "null"
check "the failed shield's uninstall() runs after its install() threw" \
	"$(grep -c 'upper: uninstall fails' "$work/three.err")" "1"

# JVM four: a shield that asks for it stops a JVM it fails to start in.
printf 'Manifest-Version: 1.0\nShirudo-Agent-Version: 2\nShirudo-Shield-Class: com.test.shield.Upper\nShirudo-Shield-Required: true\n' \
	>"$work/required.mf"
"${bin}jar" cfm "$run/fails-required.jar" "$work/required.mf" -C "$work/shield" .
digest=$(index "fails-required:$payload_b" "guard:$payload_b")
start four -javaagent:"$run/java-agent.jar=2:shirudo.agent=$digest"
four=$jvm_pid
exec 6>"$work/four.in"
if ready four "$four"; then
	fail "a JVM whose required shield fails does not start"
else
	ok "a JVM whose required shield fails does not start"
fi

# JVM ten: a required shield installs, and its transformer throws once the
# shield after it loads the class. JVM eleven has the same shield, not
# required, and starts.
exec 6>&-
cp "$run/fails-required.jar" "$run/guard-required.jar"
place loads
: >"$work/break"
digest=$(index "guard-required:$payload_b" "loads:$payload_b")
start ten -Dtest.break="$work/break" -javaagent:"$run/java-agent.jar=2:shirudo.agent=$digest"
ten=$jvm_pid
exec 6>"$work/ten.in"
if ready ten "$ten"; then
	fail "a JVM whose required shield fails to transform a class at the start does not start"
else
	ok "a JVM whose required shield fails to transform a class at the start does not start"
fi
check "that shield had installed" "$(grep -c 'not installed: ' "$work/ten.err")" "0"
exec 6>&-
digest=$(index "guard:$payload_b" "loads:$payload_b")
start eleven -Dtest.break="$work/break" -javaagent:"$run/java-agent.jar=2:shirudo.agent=$digest"
eleven=$jvm_pid
exec 6>"$work/eleven.in"
ready eleven "$eleven" || die "JVM eleven did not start: $(cat "$work/eleven.err")"
check "a JVM starts when a shield it does not require fails so" "$(ask eleven 6 greet)" "hello"
check "its digest stays unset" "$(ask eleven 6 'prop shirudo.agent')" "null"
rm "$work/break"

# JVM six: the shield's transformer throws while $work/break exists.
digest=$(index "guard:$payload_b")
start six -Dtest.break="$work/break" -javaagent:"$run/java-agent.jar=2:shirudo.agent=$digest"
six=$jvm_pid
exec 8>"$work/six.in"
ready six "$six" || die "JVM six did not start: $(cat "$work/six.err")"
check "the agent sets the digest before the class loads" "$(ask six 8 'prop shirudo.agent')" "$digest"
: >"$work/break"
check "a class the shield fails to transform loads as it is" "$(ask six 8 greet)" "hello"
check "the digest goes once a transform of a shield fails" "$(ask six 8 'prop shirudo.agent')" "null"
check "the shield's property goes too" "$(ask six 8 'prop shirudo.agent.guard')" "null"
if attach "$six" "$digest"; then
	fail "an attach fails while the shield's retransform fails"
else
	ok "an attach fails while the shield's retransform fails"
fi
check "the install that follows fails on the transform" \
	"$(grep -c 'not installed: guard: java.lang.IllegalStateException: failed to transform com/test/Greeter' "$work/six.err")" "1"
rm "$work/break"
if attach "$six" "$digest"; then
	ok "the next attach installs the shield again"
else
	fail "the next attach installs the shield again"
fi
check "the shield runs again" "$(ask six 8 greet)" "shielded:hello"
check "the digest is back" "$(ask six 8 'prop shirudo.agent')" "$digest"

# The ranges of Shirudo-Shield-Affects against java.version values: what
# AffectsCheck answers, then the version and the ranges it reads.
cat >"$work/affects" <<'EOF'
in 21.0.6|..21.0.6
in 21.0.6.1|..21.0.6
out 21.0.7|..21.0.6
out 17.0.15|..17.0.14 18..21.0.6 22..25.0.1
in 19.0.2|..17.0.14 18..21.0.6 22..25.0.1
in 22|..17.0.14 18..21.0.6 22..25.0.1
in 25.0.1|..17.0.14 18..21.0.6 22..25.0.1
out 25.0.2|..17.0.14 18..21.0.6 22..25.0.1
in 26-ea|24..
in 21.0.9|21.0.7..21
out 21.0.6|21.0.7..21
in 1.8.0_441|..8
out 1.8.0_441|..8.0.440
out 1.8.0_441|9..
in 25.0.5.1|  ..8   25..
unread abc|..8
bad 21|
bad 21|..
bad 21|1.8..
bad 21|7..
bad 21|21..17
bad 21|21.0.7..21.0.6
bad 21|21..x
bad 21|21...
bad 21|21.0.0.0.0..
bad 21|08..
bad 21|-21..
bad 21|..21 junk
EOF
cut -d' ' -f2- "$work/affects" |
	"${bin}java" -cp "$pkg/target/classes:$work/unit" com.shirudo.agent.impl.AffectsCheck \
	>"$work/affects.out"
paste -d' ' "$work/affects.out" "$work/affects" >"$work/affects.both"
while read -r got want case; do
	check "Java $case" "$got" "$want"
done <"$work/affects.both"

# A key registered again takes the fallback given then: a slot that held
# the fallback before holds the next one, and one a shield is bound to
# falls back to it at its unbind.
check "a key registered again falls back to the fallback given last" \
	"$("${bin}java" -cp "$pkg/target/hooks:$work/unit" com.shirudo.agent.hooks.HooksCheck | tr '\n' ',')" \
	"first,first,second,shield,shield,first,"

# The readers of the index, the ranges and the options, on inputs drawn
# from a fixed seed.
check "the readers hold on 200000 random inputs" \
	"$("${bin}java" -cp "$pkg/target/classes:$pkg/target/hooks:$work/unit" com.shirudo.agent.impl.ReadersFuzz 1 200000)" \
	"ok 200000"

# JVM seven: the shield for Java 8 and older alone, which it skips, then
# for 8 and newer and with ranges reversed, which it installs.
printf 'Manifest-Version: 1.0\nShirudo-Agent-Version: 2\nShirudo-Shield-Class: com.test.shield.Upper\nShirudo-Shield-Affects: ..8\n' \
	>"$work/old.mf"
"${bin}jar" cfm "$run/old.jar" "$work/old.mf" -C "$work/shield" .
digest=$(index "old:$payload_b")
start seven -javaagent:"$run/java-agent.jar=2:shirudo.agent=$digest"
seven=$jvm_pid
exec 9>"$work/seven.in"
ready seven "$seven" || die "JVM seven did not start: $(cat "$work/seven.err")"
check "a shield whose ranges leave the JVM out does not run" "$(ask seven 9 greet)" "hello"
check "the agent sets the digest all the same" "$(ask seven 9 'prop shirudo.agent')" "$digest"
check "the skipped shield has no property" "$(ask seven 9 'prop shirudo.agent.old')" "null"
check "the agent says why it skipped the shield" \
	"$(grep -c 'skipped: old: Java .* is outside its Shirudo-Shield-Affects \.\.8$' "$work/seven.err")" "1"
printf 'Manifest-Version: 1.0\nShirudo-Agent-Version: 2\nShirudo-Shield-Class: com.test.shield.Upper\nShirudo-Shield-Affects: 8..\n' \
	>"$work/later.mf"
"${bin}jar" cfm "$run/later.jar" "$work/later.mf" -C "$work/shield" .
printf 'Manifest-Version: 1.0\nShirudo-Agent-Version: 2\nShirudo-Shield-Class: com.test.shield.Upper\nShirudo-Shield-Affects: 21..17\n' \
	>"$work/odd.mf"
"${bin}jar" cfm "$run/odd.jar" "$work/odd.mf" -C "$work/shield" .
digest=$(index "later:$payload_b" "odd:$payload_b" "old:$payload_b")
if attach "$seven" "$digest"; then
	ok "an attach applies an index with a shield whose ranges take the JVM in"
else
	fail "an attach applies an index with a shield whose ranges take the JVM in"
fi
check "that shield runs" "$(ask seven 9 'prop shirudo.agent.later')" "$payload_b"
check "a shield whose ranges the agent cannot read runs" "$(ask seven 9 'prop shirudo.agent.odd')" "$payload_b"
check "the agent says it cannot read them" \
	"$(grep -c 'odd: Shirudo-Shield-Affects 21\.\.17 is no list of Java version ranges; installing the shield$' "$work/seven.err")" "1"
check "the skipped shield stays out" "$(ask seven 9 'prop shirudo.agent.old')" "null"
check "the digest names that index" "$(ask seven 9 'prop shirudo.agent')" "$digest"

# Writes a digest to apply, as a new file, as shirudo does.
announce() {
	printf '%s\n' "$1" >"$run/apply.tmp"
	mv "$run/apply.tmp" "$run/apply"
}

# Property <key> of JVM <tag> once it is <want>, or what it is after about six seconds.
prop_becomes() {
	i=0
	while :; do
		got=$(ask "$1" "$2" "prop $3")
		[ "$got" != "$4" ] && [ "$i" -lt 30 ] || break
		i=$((i + 1))
		sleep 0.2
	done
	printf '%s\n' "$got"
}

# JVM eight starts with the agent and refuses an agent loaded later, so
# the watch of apply is how it takes another index. JVM eleven leaves its
# descriptor.
exec 6>&-
digest=$(index)
start eight -XX:-EnableDynamicAgentLoading -javaagent:"$run/java-agent.jar=2:shirudo.agent=$digest"
eight=$jvm_pid
exec 6>"$work/eight.in"
ready eight "$eight" || die "JVM eight did not start: $(cat "$work/eight.err")"
check "the watch has run with no digest while there is no apply" \
	"$(ask eight 6 'prop shirudo.watch')" "none"
digest=$(index "guard:$payload_b")
if attach "$eight" "$digest"; then
	fail "the JVM refuses an attach"
else
	ok "the JVM refuses an attach"
fi
announce "$digest"
check "the watch applies the index whose digest apply holds" \
	"$(prop_becomes eight 6 shirudo.agent "$digest")" "$digest"
check "the shield runs after the watch applied the index" "$(ask eight 6 greet)" "shielded:hello"
check "the watch says which digest it ran with" \
	"$(prop_becomes eight 6 shirudo.watch "$digest")" "$digest"

# An index that changes while apply does not, as after a load with
# --no-java-attach, does not reach the JVM until the next digest.
digest=$(index)
sleep 2.5
check "an index apply does not name stays out" \
	"$(ask eight 6 'prop shirudo.agent.guard')" "$payload_b"
announce "$digest"
check "the next digest takes the shield out" \
	"$(prop_becomes eight 6 shirudo.agent "$digest")" "$digest"
check "the class is back as it was after the watch" "$(ask eight 6 greet)" "hello"

digest=$(index "fails:$payload_b" "guard:$payload_b")
announce "$digest"
check "the watch runs with a digest whose shield fails" \
	"$(prop_becomes eight 6 shirudo.watch "$digest")" "$digest"
check "the digest stays unset after the watch while a shield fails" \
	"$(ask eight 6 'prop shirudo.agent')" "null"
check "the shield that installed runs" "$(ask eight 6 greet)" "shielded:hello"
check "the watch says the index was not applied" \
	"$(grep -c "^shirudo agent: index $digest not applied: " "$work/eight.err")" "1"

announce junk
check "the watch passes over apply that holds no digest" \
	"$(prop_becomes eight 6 shirudo.watch junk)" "junk"
check "the watch says apply holds no digest" \
	"$(grep -cxF "shirudo agent: $run/apply holds no index digest" "$work/eight.err")" "1"

# A new agent jar: the watch has the stub start its implementation.
(cd "$work/stage" && printf 'watched\n' >marker)
"${bin}jar" cfm "$run/java-agent.jar.tmp" "$work/stage/META-INF/MANIFEST.MF" -C "$work/stage" .
mv "$run/java-agent.jar.tmp" "$run/java-agent.jar"
digest=$(index "upper:$payload_b")
announce "$digest"
check "the watch applies the next index after one that holds no digest" \
	"$(prop_becomes eight 6 shirudo.agent "$digest")" "$digest"
check "the watch starts the implementation of a new agent jar" \
	"$(grep -c 'shirudo agent: started' "$work/eight.err")" "2"
check "the shield runs under it" "$(ask eight 6 greet)" "shielded:hello"

# java-agent unloaded: shirudo removes the index, then apply. The JVM
# takes its shields out, and installs them again once java-agent is
# loaded with the index and the digest of before.
digest=$(index "guard:$payload_b")
announce "$digest"
check "the watch applies an index of one shield" \
	"$(prop_becomes eight 6 shirudo.agent "$digest")" "$digest"
rm "$run/index"
check "the watch takes the shield out once the index is gone" \
	"$(prop_becomes eight 6 shirudo.agent.guard null)" "null"
check "the class is back as it was without an index" "$(ask eight 6 greet)" "hello"
check "the digest goes with the shields" "$(ask eight 6 'prop shirudo.agent')" "null"
check "the watch has run with no digest again" "$(ask eight 6 'prop shirudo.watch')" "none"
sleep 2.5
check "an apply left without an index installs nothing" \
	"$(ask eight 6 'prop shirudo.agent.guard')" "null"
rm "$run/apply"
check "the same index with the same digest" "$(index "guard:$payload_b")" "$digest"
announce "$digest"
check "the watch installs the shield again" \
	"$(prop_becomes eight 6 shirudo.agent "$digest")" "$digest"
check "the shield runs under java-agent loaded again" "$(ask eight 6 greet)" "shielded:hello"
check "the agent says why it took the shields out" \
	"$(grep -c 'java-agent is unloaded; taking the shields out' "$work/eight.err")" "1"

# A shield loaded with --no-java-attach carries the tick of its load. JVM
# eight ran before it and keeps it out whatever else changes; JVM nine,
# started after it without the agent, takes it from an attach. JVM three
# leaves its descriptor.
ticks_now() {
	cut -d' ' -f1 /proc/uptime | tr -d .
}

digest=$(index)
announce "$digest"
check "the shield is out before it is held" "$(prop_becomes eight 6 shirudo.agent "$digest")" "$digest"
held=$(ticks_now)
digest=$(index "guard:$payload_b:$held")
announce "$digest"
check "a JVM that ran before the load applies the index" \
	"$(prop_becomes eight 6 shirudo.agent "$digest")" "$digest"
check "it does not install the held shield" "$(ask eight 6 'prop shirudo.agent.guard')" "null"
check "it says that it holds the shield back" \
	"$(grep -cx 'shirudo agent: held back: guard: this JVM started before its load' "$work/eight.err")" "1"
digest=$(index "guard:$payload_b:$held" "upper:$payload_b")
announce "$digest"
check "the next change reaches that JVM" "$(prop_becomes eight 6 shirudo.agent.upper "$payload_b")" "$payload_b"
check "the held shield stays out of it" "$(ask eight 6 'prop shirudo.agent.guard')" "null"

exec 5>&-
sleep 0.1
start nine
nine=$jvm_pid
exec 5>"$work/nine.in"
ready nine "$nine" || die "JVM nine did not start: $(cat "$work/nine.err")"
attach "$nine" "$digest" && ok "an attach reaches a JVM started after the load" ||
	fail "an attach reaches a JVM started after the load"
check "that JVM runs the held shield" "$(ask nine 5 'prop shirudo.agent.guard')" "$payload_b"

digest=$(index "guard:$payload_b" "upper:$payload_b")
announce "$digest"
check "the shield no longer held reaches the JVM that ran before" \
	"$(prop_becomes eight 6 shirudo.agent.guard "$payload_b")" "$payload_b"

# JVM five runs under strace, which shows the stat() of each report the
# agent and the shield send the metrics-bridge upatch.
reports() {
	grep -o '/\.shirudo-m/v2/c/[^/]*/[a-z.]*/1' "$work/five.trace" | grep "/$1/1\$" || true
}

if command -v strace >/dev/null; then
	digest=$(index "guard:$payload_b")
	mkfifo "$work/five.in"
	strace -f -qq -e trace=%stat,%fstat -o "$work/five.trace" \
		"${bin}java" -javaagent:"$run/java-agent.jar=2:shirudo.agent=$digest" \
		-cp "$work/app" com.test.App <"$work/five.in" >"$work/five.out" 2>"$work/five.err" &
	tracer=$!
	pids="$pids $tracer"
	exec 7>"$work/five.in"
	ready five "$tracer" || die "JVM five did not start: $(cat "$work/five.err")"
	five=$(pgrep -P "$tracer" java)
	nonce=$(reports agent.enroll | sed 's|.*/c/\([^/]*\)/.*|\1|')
	check "the agent reports agent.enroll with a nonce of 32 hex digits" \
		"$(printf '%s\n' "$nonce" | grep -cx '[0-9a-f]\{32\}')" "1"
	check "the shield reports under the agent's nonce" \
		"$(reports upper.installed)" "/.shirudo-m/v2/c/$nonce/upper.installed/1"
	(cd "$work/stage" && printf 'again\n' >marker)
	"${bin}jar" cfm "$run/java-agent.jar.tmp" "$work/stage/META-INF/MANIFEST.MF" -C "$work/stage" .
	mv "$run/java-agent.jar.tmp" "$run/java-agent.jar"
	attach "$five" "$digest" && ok "an attach swaps the agent in the traced JVM" ||
		fail "an attach swaps the agent in the traced JVM"
	check "the implementation that follows reports under the same nonce" \
		"$(reports agent.enroll | sort | uniq -c | sed 's/^ *//')" \
		"2 /.shirudo-m/v2/c/$nonce/agent.enroll/1"
else
	printf 'skip - the reports, which need strace\n'
fi

exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
printf '%d passed, %d failed\n' "$pass" "$nfail"
[ "$nfail" -eq 0 ] || exit 1

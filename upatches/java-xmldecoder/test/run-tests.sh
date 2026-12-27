#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatches/java-xmldecoder/test/run-tests.sh -- test the java-xmldecoder
# shield in JVMs on this host, without shirudo, on one JDK or several: a
# directory stands in for /run/shirudo-java and the JDK's attach for
# shirudo's.
#
#   upatches/java-xmldecoder/test/run-tests.sh
#
# Run fetch-libs.sh, then build.sh --jar-only here and in java-agent,
# first. Needs a JDK of release 9 or newer on PATH, which compiles the
# test programs and a shield that fails, and sha256sum.
#
#   JDKS  the JAVA_HOME directories of the JDKs to test, of release 8 or
#         newer, separated by spaces. Default: the JDK on PATH
#
# Exit status: 0 when every case passes, 1 when one fails, 2 when the
# test cannot run.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
pkg=$(dirname "$here")
agent=$(dirname "$pkg")/java-agent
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

check() {
	if [ "$2" = "$3" ]; then
		pass=$((pass + 1))
		printf 'ok - %s: %s\n' "$name" "$1"
	else
		nfail=$((nfail + 1))
		printf "not ok - %s: %s: got '%s', want '%s'\n" "$name" "$1" "$2" "$3"
	fi
}

for jar in "$pkg/java-xmldecoder.jar" "$agent/java-agent.jar"; do
	[ -s "$jar" ] || die "no $jar; run build.sh --jar-only there"
done
path_java=$(java -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java\.home = //p')
jdks=${JDKS:-$path_java}
[ -n "$jdks" ] || die "no java on PATH and no JDKS"

mkdir "$work/app" "$work/driver" "$work/second" "$work/stage" "$work/run"
javac --release 8 -Xlint:-options -d "$work/app" "$here"/app/com/test/*.java ||
	die "cannot compile the application"
rm "$work/app/com/test/Missing.class"
# --release knows only java.*, so the attach driver takes -source.
javac -source 8 -target 8 -Xlint:-options -d "$work/driver" "$agent/test/driver/com/test/Attach.java" ||
	die "cannot compile the attach driver"
javac --release 8 -Xlint:-options -d "$work/second" "$here/Retransformer.java" ||
	die "cannot compile the second agent"
printf 'Agent-Class: Retransformer\nCan-Retransform-Classes: true\n' >"$work/second.mf"
jar cfm "$work/second.jar" "$work/second.mf" -C "$work/second" .

# The shield on a decoder it does not know: it looks for one call more than
# the second of the classes it changes has.
(cd "$work/stage" && jar xf "$pkg/java-xmldecoder.jar")
sed 's/(METHOD_UTIL_INVOKE, 4,/(METHOD_UTIL_INVOKE, 5,/' \
	"$pkg/src/com/shirudo/xmldecoderguard/XmlDecoderGuard.java" >"$work/XmlDecoderGuard.java"
javac --release 8 -Xlint:-options -cp "$work/stage:$agent/java-agent.jar" -d "$work/stage" \
	"$work/XmlDecoderGuard.java" || die "cannot compile the shield that fails"
jar cfm "$work/broken.jar" "$work/stage/META-INF/MANIFEST.MF" -C "$work/stage" .

run=$work/run
cp "$agent/java-agent.jar" "$run"

sha() {
	sha256sum "$1" | cut -d' ' -f1
}

# Writes the index, naming the shield whose jar is given or none, and
# sets $digest.
index() {
	{
		printf 'shirudo-java-index 1\nagent %s\n' "$(sha "$run/java-agent.jar")"
		[ $# -eq 0 ] || printf 'shield java-xmldecoder %s\n' "$(sha "$1")"
	} >"$run/index.tmp"
	[ $# -eq 0 ] || cp "$1" "$run/java-xmldecoder.jar.tmp"
	[ $# -eq 0 ] || mv "$run/java-xmldecoder.jar.tmp" "$run/java-xmldecoder.jar"
	mv "$run/index.tmp" "$run/index"
	digest=$(sha "$run/index")
}

# Starts the application as JVM <tag> of $jdk with the JVM options given,
# its stdin on descriptor 3 and its PID in $jvm_pid, in place of the JVM
# before it.
start() {
	tag=$name-$1
	shift
	mkfifo "$work/$tag.in"
	"$jdk/bin/java" "$@" -Dtest.dir="$work" -cp "$work/app" com.test.App <"$work/$tag.in" \
		>"$work/$tag.out" 2>"$work/$tag.err" &
	jvm_pid=$!
	pids="$pids $jvm_pid"
	exec 3>"$work/$tag.in"
	lines ready 1 || die "JVM $tag did not start: $(cat "$work/$tag.err")"
}

# Waits for JVM $tag to print <count> lines that begin with <text>.
lines() {
	i=0
	while [ "$(grep -c "^$1" "$work/$tag.out")" -lt "$2" ]; do
		i=$((i + 1))
		[ "$i" -lt 600 ] || return 1
		sleep 0.1
	done
}

# The answer of JVM $tag to a command.
ask() {
	n=$(grep -c '^= ' "$work/$tag.out" || true)
	printf '%s\n' "$1" >&3
	lines '= ' $((n + 1)) || { printf 'timeout\n'; return; }
	sed -n 's/^= //p' "$work/$tag.out" | tail -1
}

# Loads agent <jar> with <options> into the JVM.
load() {
	if "$jdk/bin/java" -cp "$work/driver:$jdk/lib/tools.jar" com.test.Attach "$jvm_pid" "$1" "$2" \
		2>>"$work/$tag.attach"; then
		echo applied
	else
		echo failed
	fi
}

attach() {
	load "$run/java-agent.jar" "2:shirudo.agent=$digest"
}

# Runs every transformer again over the classes the shield changes.
retransform() {
	classes=
	for c in Method Property Object New Field; do
		classes=${classes}com.sun.beans.decoder.${c}ElementHandler,
	done
	load "$work/second.jar" "${classes}com.sun.beans.decoder.DocumentHandler"
}

guarded() {
	check "$1: each attack is refused" "$(ask attacks)" "refused*12"
	check "$1: the ordinary documents decode" "$(ask ordinary)" "decoded*10"
}

unguarded() {
	check "$1: each attack takes effect" "$(ask attacks)" "ran*12"
	check "$1: the ordinary documents decode" "$(ask ordinary)" "decoded*10"
}

shield=$pkg/java-xmldecoder.jar

test_jdk() {
	# A JVM that starts with the shield. It verifies the bootstrap loader's
	# classes, the rewritten ones among them, which a JVM does not by default.
	index "$shield"
	start started -XX:+UnlockDiagnosticVMOptions -XX:+BytecodeVerificationLocal \
		-javaagent:"$run/java-agent.jar=2:shirudo.agent=$digest"
	guarded "from the start"
	check "the agent sets the index digest" "$(ask 'prop shirudo.agent')" "$digest"
	check "the application uses the JDK by itself, in a decode too" "$(ask own)" allowed
	check "each method that fits an element has to be allowed" "$(ask names)" \
		"own ran, of Class refused, both fit refused, one fits ran, hidden refused"
	check "a class is constructed whose method names a missing one" "$(ask partial)" x
	check "a decode inside a decode" "$(ask nested)" "after refused, inside refused"
	check "the application's own SecurityException goes to its listener" "$(ask denied)" \
		"[java.lang.SecurityException: denied by the application]"
	check "another agent retransforms the classes" "$(retransform)" applied
	guarded "after another agent"
	check "a decode waits" "$(ask hold)" held
	index
	check "an attach takes the shield out" "$(attach)" applied
	check "that decode goes on without the shield" "$(ask release)" ran
	unguarded "taken out"
	check "another agent retransforms the classes again" "$(retransform)" applied
	unguarded "taken out, after another agent"
	index "$shield"
	check "a decode waits again" "$(ask hold)" held
	check "an attach installs the shield again" "$(attach)" applied
	check "that decode is guarded for the rest" "$(ask release)" refused
	guarded "installed again"
	check "a decode waits a third time" "$(ask hold)" held
	index
	attach >/dev/null
	index "$shield"
	check "the shield goes out and in during it" "$(attach)" applied
	check "that decode is guarded for the rest too" "$(ask release)" refused
	guarded "swapped"

	# A JVM that runs, and has decoded, before it gets the agent.
	start attached
	unguarded "without the agent"
	check "without the agent: each of the methods runs" "$(ask names)" \
		"own ran, of Class ran, both fit ran, one fits ran, hidden ran"
	index "$work/broken.jar"
	check "a shield that misses a call fails the attach" "$(attach)" failed
	check "it says which class and what it found" "$(grep -c \
		'not installed: .*/PropertyElementHandler: .* found {.*invoke.*=4}, expected {.*invoke.*=5}' \
		"$work/$tag.err" || true)" 1
	check "its uninstall() does not fail" "$(grep -c 'uninstall failed' "$work/$tag.err" || true)" 0
	unguarded "after the failed install"
	index "$shield"
	check "an attach installs the shield" "$(attach)" applied
	guarded "after an attach"

	# Threads that decode, from before the shield's first check on. A
	# shield taken out between a refusal and the decoder's handler for it
	# leaves the refusal to the listener, which the application counts
	# apart.
	start busy
	check "threads start before the agent" "$(ask busy)" busy
	n=0
	while [ "$n" -lt 8 ]; do
		index "$shield"
		[ "$(attach)" = applied ] || break
		index
		[ "$(attach)" = applied ] || break
		n=$((n + 1))
	done
	check "the shield goes in and out while they run" "$n" 8
	check "they end without an error" "$(ask idle)" "no errors, some ran, some refused"
	unguarded "after them"
	index "$shield"
	start busy-started -javaagent:"$run/java-agent.jar=2:shirudo.agent=$digest"
	check "threads make the first calls of the slots at once" "$(ask busy)" busy
	sleep 2
	check "they end without an error" "$(ask idle)" "no errors, some refused"
	check "each refusal ended its decode" \
		"$(grep -c '^busy: .* 0 refused to the listener$' "$work/$tag.err" || true)" 1

	# A JVM without java.desktop has no decoder to guard.
	if [ -e "$jdk/lib/modules" ]; then
		start bare --limit-modules java.base,java.instrument \
			-javaagent:"$run/java-agent.jar=2:shirudo.agent=$digest"
		check "a JVM without XMLDecoder counts as having the index" \
			"$(ask 'prop shirudo.agent')" "$digest"
		check "the shield says why it changed no class" \
			"$(grep -c '^XMLDecoder guard not needed: ' "$work/$tag.err")" 1
	fi
	exec 3>&-
	check "no transform failed but the one that had to" \
		"$(cat "$work/$name"-*.err | grep 'failed to transform' | grep -vc '=5}' || true)" 0
}

for jdk in $jdks; do
	[ -x "$jdk/bin/java" ] || die "no JDK in $jdk"
	name="Java $("$jdk/bin/java" -version 2>&1 | sed -n 's/.*version "\([^"]*\)".*/\1/p')"
	name=$(printf '%s' "$name" | tr ' ' -)
	test_jdk
done
printf '%d passed, %d failed\n' "$pass" "$nfail"
[ "$nfail" -eq 0 ] || { cat "$work"/*.err "$work"/*.attach | uniq -c >&2; exit 1; }

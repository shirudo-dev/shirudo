#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatches/java-exec/test/run-tests.sh -- test the java-exec shield in JVMs on
# this host, without shirudo: a directory stands in for /run/shirudo-java
# and the JDK's attach for shirudo's.
#
#   [JAVA=<java>] upatches/java-exec/test/run-tests.sh
#
# Run fetch-libs.sh, then build.sh --jar-only here and in java-agent, first. Needs a JDK of
# release 9 or newer; the tests run in the JVM of $JAVA, java by default.
#
# Exit status: 0 when every case passes, 1 when one fails, 2 when the
# test cannot run.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
pkg=$(dirname "$here")
agent=$(dirname "$pkg")/java-agent
probes=$(dirname "$pkg")/test
name=java-exec
java=${JAVA:-java}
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
		printf 'ok - %s\n' "$1"
	else
		nfail=$((nfail + 1))
		printf "not ok - %s: got '%s', want '%s'\n" "$1" "$2" "$3"
	fi
}

for jar in "$pkg/$name.jar" "$agent/java-agent.jar"; do
	[ -s "$jar" ] || die "no $jar; run build.sh --jar-only there"
done
run=$work/run
mkdir "$work/app" "$work/probe" "$work/driver" "$run"
javac --release 8 -Xlint:-options -d "$work/app" "$here/app/com/test/App.java"
javac --release 9 -Xlint:-options -d "$work/probe" "$probes/ExecShell.java"
javac -d "$work/driver" "$agent/test/driver/com/test/Attach.java"
cp "$pkg/$name.jar" "$agent/java-agent.jar" "$run"
payload=$(sha256sum "$run/$name.jar" | cut -d' ' -f1)
release=$("$java" -XshowSettings:properties -version 2>&1 |
	sed -n 's/^ *java.specification.version = \(1\.\)\{0,1\}//p')

# Writes the index, which names the shield (loaded) or no shield (unloaded).
index() {
	printf 'shirudo-java-index 1\nagent %s\n' "$payload" >"$run/index"
	[ "$1" = unloaded ] || printf 'shield %s %s\n' "$name" "$payload" >>"$run/index"
	digest=$(sha256sum "$run/index" | cut -d' ' -f1)
}

# Starts the application as JVM <tag> with the options that follow, its
# stdin on descriptor 3 and its PID in $jvm_pid, in place of the JVM before.
start() {
	tag=$1
	shift
	mkfifo "$work/$tag.in"
	"$java" "$@" -cp "$work/app" com.test.App <"$work/$tag.in" >"$work/$tag.out" 2>"$work/$tag.err" &
	jvm_pid=$!
	pids="$pids $jvm_pid"
	exec 3>"$work/$tag.in"
	lines "$tag" ready 1 || die "JVM $tag did not start: $(cat "$work/$tag.err")"
}

# Waits for JVM <tag> to print <count> lines that begin with <text>.
lines() {
	i=0
	while [ "$(grep -c "^$2" "$work/$1.out")" -lt "$3" ]; do
		i=$((i + 1))
		[ "$i" -lt 300 ] || return 1
		sleep 0.1
	done
}

# The answer of JVM $tag to a command.
ask() {
	n=$(grep -c '^= ' "$work/$tag.out" || true)
	printf '%s\n' "$1" >&3
	lines "$tag" '= ' $((n + 1)) || { printf 'timeout\n'; return; }
	sed -n 's/^= //p' "$work/$tag.out" | tail -1
}

# A JVM of release 8 answers an attach with a bare 0, which the JDK of a
# later release takes for a failure.
attach() {
	if out=$(java -cp "$work/driver" com.test.Attach "$jvm_pid" "$run/java-agent.jar" \
		"2:shirudo.agent=$digest" 2>&1) ||
		[ "$release $out" = "8 agent failed: Failed to load agent library: 0" ]; then
		echo applied
	else
		printf '%s\n' "$out" >>"$work/attach.err"
		echo failed
	fi
}

# The exit status of the test program in a JVM with the options given.
probe() {
	"$java" "$@" >"$work/probe.out" 2>&1 && echo 0 || echo $?
}

index loaded
at_start="-javaagent:$run/java-agent.jar=2:shirudo.agent=$digest"
# ExecShell starts a pipeline, which release 8 cannot.
if [ "$release" -ge 9 ]; then
	check "execShell without the shield" "$(probe -cp "$work/probe" ExecShell)" 1
	check "execShell with the shield" "$(probe "$at_start" -cp "$work/probe" ExecShell)" 0
	# The JVM verifies no java.base class unless told to.
	check "the rewritten ProcessBuilder verifies" "$(probe -XX:+UnlockDiagnosticVMOptions \
		-XX:+BytecodeVerificationLocal "$at_start" -cp "$work/probe" ExecShell)" 0
fi

start fresh "$at_start"
check "a JVM started with the shield refuses the chain" "$(ask chain)" refused
check "it runs a single command" "$(ask single)" ran
check "it has the index" "$(ask 'prop shirudo.agent')" "$digest"

start running
check "a JVM without the shield runs the chain" "$(ask chain)" ran
check "an attach installs the shield" "$(attach)" applied
check "the chain is refused" "$(ask chain)" refused
check "a single command still runs" "$(ask single)" ran
index unloaded
check "an attach takes the shield out" "$(attach)" applied
check "the chain runs again" "$(ask chain)" ran
check "the JVM does not have the shield" "$(ask "prop shirudo.agent.$name")" null
index loaded
check "an attach installs the shield again" "$(attach)" applied
check "the chain is refused again" "$(ask chain)" refused

[ "$nfail" -eq 0 ] || { cat "$work"/*.err >&2; exit 1; }

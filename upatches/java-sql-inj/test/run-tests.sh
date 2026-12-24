#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatches/java-sql-inj/test/run-tests.sh -- test the java-sql-inj shield
# in JVMs on this host, without shirudo and without a database: a
# directory stands in for /run/shirudo-java, the JDK's attach for
# shirudo's, and a class that implements Statement for a JDBC driver.
#
#   upatches/java-sql-inj/test/run-tests.sh
#
# Run fetch-libs.sh, then build.sh --jar-only here and in java-agent,
# first. Needs a JDK of release 11 or newer.
#
# Exit status: 0 when every case passes, 1 when one fails, 2 when the
# test cannot run.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
pkg=$(dirname "$here")
agent=$(dirname "$pkg")/java-agent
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

for jar in "$pkg/java-sql-inj.jar" "$agent/java-agent.jar"; do
	[ -s "$jar" ] || die "no $jar; run build.sh --jar-only there"
done
run=$work/run
mkdir "$work/app" "$work/driver" "$run"
# A Statement whose method is so close to the JVM's limit of 65535 bytes
# that the call of the shield does not fit: each increment takes three.
awk 'BEGIN {
	print "package com.test;"
	print "abstract class Broken implements java.sql.Statement {"
	print "static void executeLong(String sql) { int n = 0;"
	for (i = 0; i < 21843; i++)
		print "n++;"
	print "} }"
}' >"$work/Broken.java"
javac -d "$work/app" "$here/app/com/test/App.java" "$work/Broken.java"
javac -d "$work/driver" "$agent/test/driver/com/test/Attach.java"
cp "$pkg/java-sql-inj.jar" "$agent/java-agent.jar" "$run"
payload=$(sha256sum "$run/java-sql-inj.jar" | cut -d' ' -f1)
printf 'shirudo-java-index 1\nagent %s\nshield java-sql-inj %s\n' "$payload" "$payload" >"$run/index"
digest=$(sha256sum "$run/index" | cut -d' ' -f1)

# Starts the application as JVM <tag>, its stdin on descriptor 3 and its
# PID in $jvm_pid, in place of the JVM before it.
start() {
	tag=$1
	mkfifo "$work/$tag.in"
	java -cp "$work/app" com.test.App <"$work/$tag.in" >"$work/$tag.out" 2>"$work/$tag.err" &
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

attach() {
	if java -cp "$work/driver" com.test.Attach "$jvm_pid" "$run/java-agent.jar" \
		"2:shirudo.agent=$digest" 2>>"$work/attach.err"; then
		echo applied
	else
		echo failed
	fi
}

start whole
check "a driver without the shield runs the query" "$(ask query)" ran
check "an attach installs the shield" "$(attach)" applied
check "the driver loaded before it blocks the query" "$(ask query)" blocked
check "it blocks a batch" "$(ask batch)" blocked
check "it blocks a statement a connection prepares" "$(ask prepare)" blocked
check "it runs a query with the pattern inside a literal" "$(ask benign)" ran
check "the JVM has the index" "$(ask 'prop shirudo.agent')" "$digest"
check "a class it cannot rewrite loads after it" "$(ask 'load Broken')" Broken
check "the shield names that class" \
	"$(grep -c '^\[RASP Agent\] com.test.Broken is not guarded: ' "$work/whole.err")" 1
check "the driver still blocks the query" "$(ask query)" blocked

start broken
check "a class the shield cannot rewrite is loaded" "$(ask 'load Broken')" Broken
check "the driver is loaded too" "$(ask query)" ran
check "the attach fails" "$(attach)" failed
check "the JVM does not have the index" "$(ask 'prop shirudo.agent')" null
check "the JVM does not have the shield" "$(ask 'prop shirudo.agent.java-sql-inj')" null
check "the agent says why" \
	"$(grep -c 'not installed: java-sql-inj: .*a loaded JDBC class is not guarded' "$work/broken.err")" 1
check "the driver is back as it was" "$(ask query)" ran

[ "$nfail" -eq 0 ] || { cat "$work"/*.err >&2; exit 1; }

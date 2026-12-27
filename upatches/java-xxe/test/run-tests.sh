#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatches/java-xxe/test/run-tests.sh -- test the java-xxe shield in JVMs
# on this host, on one JDK or several, without shirudo: a directory stands
# in for /run/shirudo-java, and the JDK's attach for shirudo's.
#
#   upatches/java-xxe/test/run-tests.sh
#
# Run build.sh --jar-only here and in java-agent first.
#
#   JDKS  JAVA_HOME directories of release 8 or newer, space separated.
#         Default: JAVA_HOME
#
# Exit status: 0 when every case passes, 1 when one fails, 2 when the
# test cannot run.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
pkg=$(dirname "$here")
agent=$(dirname "$pkg")/java-agent
jdks=${JDKS:-${JAVA_HOME:-}}
property=javax.xml.accessExternalDTD
reads="general=read parameter=read subset=read internal=read"
refuses="general=refused parameter=refused subset=refused internal=read"
pass=0
nfail=0
work=
jvm_pid=

cleanup() {
	[ -z "$jvm_pid" ] || kill "$jvm_pid" 2>/dev/null || true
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
		printf 'ok - %s\n' "$1"
	else
		nfail=$((nfail + 1))
		printf "not ok - %s: got '%s', want '%s'\n" "$1" "$2" "$3"
	fi
}

[ -n "$jdks" ] || die "set JDKS or JAVA_HOME"
for jar in "$pkg/java-xxe.jar" "$agent/java-agent.jar"; do
	[ -s "$jar" ] || die "no $jar; run build.sh --jar-only there"
done
run=$work/run
mkdir "$run" "$work/docs"
cp "$pkg/java-xxe.jar" "$agent/java-agent.jar" "$run"
printf SECRET >"$work/docs/text"
printf '<!ENTITY e "SECRET">' >"$work/docs/dtd"
payload=$(sha256sum "$run/java-xxe.jar" | cut -d' ' -f1)

# Writes the index, with the shield or without it, and sets $digest.
index() {
	{
		printf 'shirudo-java-index 1\nagent %s\n' "$payload"
		[ "$1" = without ] || printf 'shield java-xxe %s\n' "$payload"
	} >"$run/index"
	digest=$(sha256sum "$run/index" | cut -d' ' -f1)
}

# Before the next JVM starts: it would inherit descriptor 3 and hold the
# stdin of this one open.
stop() {
	exec 3>&-
	[ -z "$jvm_pid" ] || wait "$jvm_pid" || true
	jvm_pid=
}

# Starts the application on $jdk as JVM <tag> with the JVM options given,
# its stdin on descriptor 3 and its PID in $jvm_pid, in place of the JVM
# before it, which ends with its stdin.
start() {
	stop
	tag=$1
	shift
	rm -f "$work/$tag.in"
	mkfifo "$work/$tag.in"
	"$jdk/bin/java" "$@" -cp "$work/app" com.test.App "$work/docs" \
		<"$work/$tag.in" >"$work/$tag.out" 2>"$work/$tag.err" &
	jvm_pid=$!
	exec 3>"$work/$tag.in"
	lines ready 1 || die "JVM $tag did not start: $(cat "$work/$tag.err")"
}

# Waits for JVM $tag to print <count> lines that begin with <text>.
lines() {
	i=0
	while [ "$(grep -c "^$1" "$work/$tag.out")" -lt "$2" ]; do
		i=$((i + 1))
		[ "$i" -lt 300 ] || return 1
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

attach() {
	if "$jdk/bin/java" -cp "$work/driver:$tools" com.test.Attach "$jvm_pid" \
		"$run/java-agent.jar" "2:shirudo.agent=$digest" 2>>"$work/$tag.err"; then
		echo applied
	else
		echo failed
	fi
}

# New DOM, SAX and StAX parsers of JVM $tag against <outcomes>.
parsers() {
	for parser in dom sax stax; do
		check "$1: $parser" "$(ask "$parser")" "$2"
	done
}

shield() {
	ask 'prop shirudo.agent.java-xxe'
}

value() {
	ask "prop $property"
}

for jdk in $jdks; do
	printf '# %s\n' "$("$jdk/bin/java" -version 2>&1 | head -1)"
	# The attach API of a JDK 8 is in tools.jar, which later ones lack.
	tools=$jdk/lib/tools.jar
	rm -rf "$work/app" "$work/driver"
	mkdir "$work/app" "$work/driver"
	"$jdk/bin/javac" -d "$work/app" "$here/app/com/test/App.java"
	"$jdk/bin/javac" -cp "$tools" -d "$work/driver" "$agent/test/driver/com/test/Attach.java"

	index with
	start began "-javaagent:$run/java-agent.jar=2:shirudo.agent=$digest"
	check "started with the shield: the JVM has the index" "$(ask 'prop shirudo.agent')" "[$digest]"
	check "started with the shield: it is installed" "$(shield)" "[$payload]"
	check "started with the shield: no protocol is allowed" "$(value)" "[]"
	parsers "started with the shield" "$refuses"
	index without
	check "an attach takes the shield out" "$(attach)" applied
	check "taken out: the property is gone" "$(value)" null
	parsers "taken out" "$reads"

	start ran
	parsers "without the agent" "$reads"
	index with
	check "an attach installs the shield" "$(attach)" applied
	check "attached: no protocol is allowed" "$(value)" "[]"
	parsers "attached" "$refuses"
	check "attached: a parser made before still fetches" "$(ask held)" "$reads"
	index without
	check "a second attach takes it out" "$(attach)" applied
	parsers "taken out after an attach" "$reads"
	index with
	check "a third attach installs it again" "$(attach)" applied
	check "installed again: no protocol is allowed" "$(value)" "[]"
	parsers "installed again" "$refuses"

	# The application sets a value while the shield is in, first an equal
	# one, which only its identity tells from the shield's.
	ask set >/dev/null
	index without
	check "taken out after the application set the empty value" "$(attach)" applied
	check "the application's empty value stays" "$(value)" "[]"
	index with
	check "an attach takes the empty value as it is" "$(attach)" applied
	ask 'set file' >/dev/null
	index without
	check "taken out after the application set another value" "$(attach)" applied
	check "the application's other value stays" "$(value)" "[file]"
	index with
	check "an attach fails on another value" "$(attach)" failed
	check "the shield is not installed" "$(shield)" null
	check "the JVM does not have the index" "$(ask 'prop shirudo.agent')" null
	check "the other value stays" "$(value)" "[file]"

	# The application replaces the table of system properties.
	index with
	start replaced "-javaagent:$run/java-agent.jar=2:shirudo.agent=$digest"
	ask copy >/dev/null
	index without
	check "taken out after the application copied the properties" "$(attach)" applied
	check "copied: the property is gone" "$(value)" null
	index with
	check "an attach installs the shield in the copy" "$(attach)" applied
	ask wrap >/dev/null
	index without
	check "taken out after the properties became defaults" "$(attach)" applied
	check "defaults: the property is gone" "$(value)" null
	parsers "defaults" "$reads"
	ask 'set file' >/dev/null
	ask wrap >/dev/null
	index with
	check "an attach fails on another value among the defaults" "$(attach)" failed
	check "the value among the defaults stays" "$(value)" "[file]"

	start other "-D$property=file" "-javaagent:$run/java-agent.jar=2:shirudo.agent=$digest"
	check "another value on the command line: the shield is not installed" "$(shield)" null
	check "another value on the command line: the agent says why" \
		"$(grep -c "not installed: java-xxe: .*$property is already set to \"file\"; the JVM is not guarded" \
			"$work/other.err")" 1
	check "another value on the command line: it stays" "$(value)" "[file]"
	parsers "another value on the command line" "$reads"

	start empty "-D$property=" "-javaagent:$run/java-agent.jar=2:shirudo.agent=$digest"
	check "the empty value on the command line: the shield is installed" "$(shield)" "[$payload]"
	parsers "the empty value on the command line" "$refuses"
	index without
	check "an attach takes the shield out of that JVM" "$(attach)" applied
	check "the empty value of the command line stays" "$(value)" "[]"
	parsers "the empty value without the shield" "$refuses"
done

stop
printf '%d passed, %d failed\n' "$pass" "$nfail"
[ "$nfail" -eq 0 ] || { cat "$work"/*.err >&2; exit 1; }

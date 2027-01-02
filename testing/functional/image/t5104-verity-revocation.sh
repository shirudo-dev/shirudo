#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t5104 -- a signed config that revokes the boot signer purges what it
# signed, a BPF upatch, an XDP upatch, a Java shield and java-agent,
# java-agent last, in a pass of its own. A JVM that runs through the
# revocation is told before java-agent goes and takes the shield out. A
# JVM started without the agent after the loads runs no shield, and the
# purge leaves it alone.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
: "${SHIRUDO_TEST_KEY_FIXTURES:?signed key fixtures are required}"
: "${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}"
command -v java >/dev/null 2>&1 || test_skip_all "no java"
work=${SHIRUDO_TEST_REVOKE_RESULTS:-$(mktemp -d)}
mkdir -p "$work"
export SHIRUDO_BIN SHIRUDO_TEST_KEY_FIXTURES SHIRUDO_TEST_FIXTURES_DIR
JVM=
PLAIN=

cleanup() {
	[ -z "$JVM" ] || kill -9 "$JVM" 2>/dev/null || :
	[ -z "$PLAIN" ] || kill -9 "$PLAIN" 2>/dev/null || :
	"$SHIRUDO_BIN" upatch unload "$SHIRUDO_TEST_FIXTURES_DIR/java-agent.unload.upatch" \
		>/dev/null 2>&1 || :
}
trap cleanup EXIT

# The JVM said the line <line>, within 60 s.
jvm_said_line() {
	i=0
	until grep -qx "$1" "$work/jvm.log"; do
		i=$((i + 1))
		[ $i -lt 120 ] || return 1
		sleep 0.5
	done
}

# The JVM said "idle shield many-020 <word>".
jvm_said() {
	jvm_said_line "idle shield many-020 $1"
}

test_expect_success 'signed revocation fixture retains the primary and names the boot signer' '
	python3 functional/image/t5104-verity-revocation.py initial "$work"
'

# A JVM without the agent's options, which the loads attach to.
env -u JAVA_TOOL_OPTIONS -u JDK_JAVA_OPTIONS java \
	-cp "$SHIRUDO_TEST_FIXTURES_DIR/idle-shield.jar" shirudo.test.Sleep \
	>"$work/jvm.log" 2>&1 &
JVM=$!

test_expect_success 'boot signer loads a pinned upatch with verified NV evidence' '
	jvm_said_line ready &&
	python3 functional/image/t5104-verity-revocation.py load "$work"
'
test_expect_success 'a JVM that runs takes the Java shield the boot signer signed' '
	jvm_said installed
'
# A JVM without the agent's options, started once nothing loads any more:
# the purge only unloads.
env -u JAVA_TOOL_OPTIONS -u JDK_JAVA_OPTIONS java \
	-cp "$SHIRUDO_TEST_FIXTURES_DIR/idle-shield.jar" shirudo.test.Sleep \
	>"$work/plain.log" 2>&1 &
PLAIN=$!

test_expect_success 'a JVM started after the loads runs no agent' '
	i=0 &&
	until grep -qx ready "$work/plain.log"; do
		i=$((i + 1)) && [ $i -lt 120 ] && sleep 0.5 || exit 1
	done
'
test_expect_success 'signed CONFIG revocation unlinks its signer and purges its measured upatch' '
	python3 functional/image/t5104-verity-revocation.py revoke "$work"
'
test_expect_success 'the JVM takes the revoked Java shield out' '
	jvm_said uninstalled ||
	{ cat "$work/jvm.log" >&2; false; }
'
test_expect_success 'the purge leaves the JVM without the agent alone' '
	kill -0 "$PLAIN" &&
	! grep -q "shirudo agent" "$work/plain.log" &&
	! grep -q "A Java agent has been loaded dynamically" "$work/plain.log" ||
	{ cat "$work/plain.log" >&2; false; }
'
test_done

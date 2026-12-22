#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3024 -- the readers of the Java agent of upatches/java-agent, which
# every JVM on a target runs: the index of shields shirudo writes, the
# Shirudo-Shield-Affects ranges of a shield's manifest and the options
# that start the agent. ReadersFuzz, beside the agent's own tests, gives
# them inputs drawn from fixed seeds and checks each against a reading
# of its own. Needs a JDK; the host tier skips without one.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

command -v javac >/dev/null 2>&1 || test_skip_all "no javac"
command -v java >/dev/null 2>&1 || test_skip_all "no java"

AGENT=../upatches/java-agent
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

test_expect_success 'the agent and ReadersFuzz compile' '
	javac -d "$WORK" "$AGENT"/hooks/com/shirudo/agent/hooks/v1/*.java \
		"$AGENT"/src/com/shirudo/agent/*.java \
		"$AGENT"/src/com/shirudo/agent/impl/*.java \
		"$AGENT"/src/com/shirudo/agent/api/v1/*.java \
		"$AGENT"/test/unit/com/shirudo/agent/impl/ReadersFuzz.java
'

for seed in 1 2 3; do
	test_expect_success "the readers hold on 100000 inputs of seed $seed" '
		java -cp "$WORK" com.shirudo.agent.impl.ReadersFuzz '"$seed"' 100000 \
			>"$WORK/out" 2>&1 &&
		[ "$(cat "$WORK/out")" = "ok 100000" ] ||
		{ cat "$WORK/out" >&2; false; }
	'
done

test_done

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9129 -- a signed config that revokes a key on a node whose JVMs run
# Java shields of two signers. t9128 leaves the node on a tree whose one
# shield the operator key signed, with no java-agent. The node then loads
# java-agent and another shield that the boot signer of the bundle
# signed, and two JVMs start: one with the options of the node, which
# runs both shields, and one without, which runs no agent. The config
# image config-revoke revokes the boot signer:
#
# - the node purges that signer's shield and then java-agent, and keeps
#   the operator's shield;
# - the JVM with the agent is asked while java-agent is still loaded, for
#   the revoked shield alone, and takes the operator's shield out too
#   once java-agent is gone;
# - the JVM without the agent is left alone;
# - the node refuses another load of what the revoked key signed.
#
# end2end/host.sh runs it after t9128, with END2END_SHARD=java, against
# the same edge node.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
STACK_NAME=${STACK_NAME:-shirudo-end2end}
RUNTIME=/usr/local/bin/shirudo-runtime
ARCHIVES=/var/lib/shirudo/upatches
INDEX=/run/shirudo-java/index
HELPER="sh /workspace/shirudo/testing/end2end/java_full_jvm.sh"
KEPT=shirudo-test-java-full-001
REVOKED=shirudo-test-revoked-java

[ -n "${END2END_KEYS-}" ] && [ -n "${TEST_VM_HOST_BUNDLE-}" ] ||
	test_skip_all "end2end/host.sh runs it with END2END_SHARD=java"
for f in "$TEST_VM_HOST_BUNDLE/fixtures/idle-shield.jar" \
	"$TEST_VM_HOST_BUNDLE/verity/java-agent-revoked.upatch" \
	"$TEST_VM_HOST_BUNDLE/verity/$REVOKED.upatch" \
	"$TEST_VM_HOST_BUNDLE/verity/config-revoke.img"; do
	[ -s "$f" ] || test_skip_all "the bundle has no $f"
done
. ./vm/stack-lib.sh
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the edge node is not up"
W=$(mktemp -d)
trap 'on edge "$HELPER stop" >/dev/null 2>&1 || :; rm -rf "$W"' EXIT
# The node mounts the checkout, and the bundle with it.
BUNDLE=/mnt/shirudo-src/${TEST_VM_HOST_BUNDLE#"$REPO"/}
IDLE=$BUNDLE/fixtures/idle-shield.jar

test_expect_success 'the node holds the shield the operator signed, and no java-agent' '
	on edge "test -e $ARCHIVES/$KEPT.upatch &&
		! test -e $ARCHIVES/java-agent.upatch && ! test -e $INDEX"
'

test_expect_success 'it loads java-agent and a shield that the boot signer signed' '
	on edge "$RUNTIME upatch load $BUNDLE/verity/java-agent-revoked.upatch" \
		>"$W/agent.log" 2>&1 &&
	on edge "$RUNTIME upatch load $BUNDLE/verity/$REVOKED.upatch" \
		>"$W/shield.log" 2>&1 &&
	on edge "grep -q \"^shield $KEPT \" $INDEX &&
		grep -q \"^shield $REVOKED \" $INDEX" ||
	{ cat "$W/agent.log" "$W/shield.log" >&2; false; }
'

test_expect_success 'a JVM started with the options of the node runs both shields' '
	on edge "$HELPER start rev $IDLE \
		-javaagent:/run/shirudo-java/java-agent.jar=2:shirudo.agent=\$(sha256sum $INDEX | cut -d\" \" -f1)" &&
	on edge "$HELPER ready rev" &&
	on edge "$HELPER said rev 1 1 installed" &&
	on edge "$HELPER said rev 20 20 installed"
'

test_expect_success 'a JVM started without them runs no agent' '
	on edge "$HELPER start revplain $IDLE" &&
	on edge "$HELPER ready revplain" &&
	on edge "$HELPER plain revplain"
'

test_expect_success 'the config that revokes the boot signer purges its shield and java-agent' '
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-revoke" \
		>"$W/revoke.log" 2>&1 &&
	on edge "! test -e $ARCHIVES/$REVOKED.upatch &&
		! test -e $ARCHIVES/java-agent.upatch && ! test -e $INDEX &&
		test -e $ARCHIVES/$KEPT.upatch" &&
	grep -n "^keys revoke: .* unloaded and purged" "$W/revoke.log" >"$W/purged" &&
	test "$(wc -l <"$W/purged")" = 2 &&
	sed -n "\$p" "$W/purged" | grep -q "keys revoke: java-agent " &&
	test "$(grep -c "^upatch keys revoke: .* running JVMs applied the Java shields" "$W/revoke.log")" = 1 &&
	grep -q "^upatch keys revoke: 1 Java upatch: 1 running JVMs applied the Java shields" "$W/revoke.log" ||
	{ cat "$W/revoke.log" >&2; false; }
'

test_expect_success 'the JVM with the agent takes the revoked shield out, then the other without java-agent' '
	on edge "$HELPER said rev 20 20 uninstalled" &&
	on edge "$HELPER said rev 1 1 uninstalled" &&
	on edge "$HELPER alive rev revplain" >&2
'

test_expect_success 'the purge leaves the JVM without the agent alone' '
	on edge "$HELPER plain revplain"
'

test_expect_success 'the node refuses a load of what the revoked key signed' '
	! on edge "$RUNTIME upatch load $BUNDLE/verity/$REVOKED.upatch" \
		>"$W/again.log" 2>&1 &&
	on edge "! test -e $ARCHIVES/$REVOKED.upatch"
'

test_done

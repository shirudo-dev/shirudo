#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9130 -- a signed config that revokes two keys under a running JVM,
# whichever of them signed java-agent. The node booted from the config
# image config-live-new-key, so it enrolled three signers: the operator
# key and the boot and live signers of the bundle. Its edge config trusts
# only the first two, and a Java upatch is checked against the signers
# the active config trusts, so the node first activates
# config-live-new-key again. It loads java-agent and a shield that the
# boot signer signed and a shield that the live signer signed, and two
# JVMs start: one with the options of the node, which runs both shields,
# and one without, which runs no agent. The
# config image config-revoke-two revokes both signers:
#
# - the node purges the two shields first and java-agent last, though
#   the records of the two keys come in the order the directory gives;
# - the JVM with the agent takes both shields out: it is told once of
#   the shields of both keys, while java-agent is still loaded;
# - the JVM without the agent is left alone;
# - the node refuses another load of what either key signed.
#
# end2end/host.sh runs it last in the java shard, against a fresh edge
# node booted with TEST_VM_BOOT_CONFIG=config-live-new-key.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
STACK_NAME=${STACK_NAME:-shirudo-end2end}
RUNTIME=/usr/local/bin/shirudo-runtime
ARCHIVES=/var/lib/shirudo/upatches
INDEX=/run/shirudo-java/index
HELPER="sh /workspace/shirudo/testing/end2end/java_full_jvm.sh"
BOOT=shirudo-test-revoked-java
LIVE=shirudo-test-live-java

[ -n "${END2END_KEYS-}" ] && [ -n "${TEST_VM_HOST_BUNDLE-}" ] ||
	test_skip_all "end2end/host.sh runs it with END2END_SHARD=java"
for f in "$TEST_VM_HOST_BUNDLE/fixtures/idle-shield.jar" \
	"$TEST_VM_HOST_BUNDLE/verity/java-agent-revoked.upatch" \
	"$TEST_VM_HOST_BUNDLE/verity/$BOOT.upatch" \
	"$TEST_VM_HOST_BUNDLE/verity/$LIVE.upatch" \
	"$TEST_VM_HOST_BUNDLE/verity/config-revoke-two.img"; do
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

test_expect_success 'a config that trusts the live signer, enrolled at boot, is activated' '
	on edge "! test -e $INDEX" &&
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-live-new-key" \
		>"$W/trust.log" 2>&1 ||
	{ cat "$W/trust.log" >&2; false; }
'

test_expect_success 'the node loads what each of the two signers signed' '
	for upatch in java-agent-revoked $BOOT $LIVE; do
		on edge "$RUNTIME upatch load $BUNDLE/verity/$upatch.upatch" \
			>"$W/$upatch.log" 2>&1 ||
		{ cat "$W/$upatch.log" >&2; return 1; }
	done &&
	on edge "grep -q \"^shield $BOOT \" $INDEX && grep -q \"^shield $LIVE \" $INDEX"
'

test_expect_success 'a JVM started with the options of the node runs both shields' '
	on edge "$HELPER start two $IDLE \
		-javaagent:/run/shirudo-java/java-agent.jar=2:shirudo.agent=\$(sha256sum $INDEX | cut -d\" \" -f1)" &&
	on edge "$HELPER ready two" &&
	on edge "$HELPER said two 19 20 installed"
'

test_expect_success 'a JVM started without them runs no agent' '
	on edge "$HELPER start twoplain $IDLE" &&
	on edge "$HELPER ready twoplain" &&
	on edge "$HELPER plain twoplain"
'

test_expect_success 'the config that revokes both signers purges the two shields, then java-agent' '
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-revoke-two" \
		>"$W/revoke.log" 2>&1 &&
	on edge "! test -e $ARCHIVES/$BOOT.upatch && ! test -e $ARCHIVES/$LIVE.upatch &&
		! test -e $ARCHIVES/java-agent.upatch && ! test -e $INDEX" &&
	grep "^keys revoke: .* unloaded and purged" "$W/revoke.log" >"$W/purged" &&
	test "$(wc -l <"$W/purged")" = 3 &&
	sed -n "\$p" "$W/purged" | grep -q "^keys revoke: java-agent " &&
	test "$(grep -c "^upatch keys revoke: .* running JVMs applied the Java shields" "$W/revoke.log")" = 1 &&
	grep -q "^upatch keys revoke: 2 Java upatches: 1 running JVMs applied the Java shields" "$W/revoke.log" ||
	{ cat "$W/revoke.log" >&2; false; }
'

test_expect_success 'the JVM with the agent takes the shield of each key out' '
	on edge "$HELPER said two 19 20 uninstalled" &&
	on edge "$HELPER alive two twoplain" >&2
'

test_expect_success 'the purge leaves the JVM without the agent alone' '
	on edge "$HELPER plain twoplain"
'

test_expect_success 'the node refuses a load of what either key signed' '
	for upatch in $BOOT $LIVE; do
		! on edge "$RUNTIME upatch load $BUNDLE/verity/$upatch.upatch" \
			>"$W/again.log" 2>&1 &&
		on edge "! test -e $ARCHIVES/$upatch.upatch" || return 1
	done
'

test_done

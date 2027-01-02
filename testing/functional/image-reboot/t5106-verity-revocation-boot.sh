#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t5106 -- a config that revokes a BPF signer, staged and then activated
# by the next boot. The boot enrolls no revoked key, purges the archive of
# what that key signed before the restore and binds the register from the
# initrd as any boot does. The signer signed a Java shield too, which the
# boot purges, while java-agent and a shield the primary signed come back:
# the index names the one and not the other, and a JVM started with the
# options of the node runs the restored shield and not the revoked one.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v java >/dev/null 2>&1 || test_skip_all "no java"
: "${SHIRUDO_TEST_KEY_FIXTURES:?signed key fixtures are required}"
: "${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}"
: "${SHIRUDO_TEST_RESULTS:?results that outlive the reboot are required}"
work=$SHIRUDO_TEST_RESULTS/revocation-boot
mkdir -p "$work"
export SHIRUDO_BIN SHIRUDO_TEST_KEY_FIXTURES SHIRUDO_TEST_FIXTURES_DIR
py=functional/image-reboot/t5106-verity-revocation-boot.py
JVM=
trap '[ -z "$JVM" ] || kill -9 "$JVM" 2>/dev/null || :' EXIT

case ${SHIRUDO_TEST_BOOT:-1} in
1)
	test_expect_success 'the boot signer loads a upatch that is pinned and archived' '
		python3 "$py" load "$work"
	'
	test_expect_success 'staging the revocation leaves this boot as it is' '
		python3 "$py" stage "$work"
	'
	;;
2)
	test_expect_success 'the next boot activates the staged config from the initrd' '
		python3 "$py" booted "$work"
	'
	test_expect_success 'the boot enrolled no revoked signer and restored nothing it signed' '
		python3 "$py" purged "$work"
	'
	test_expect_success 'a load the revoked signer signed is refused and changes nothing' '
		python3 "$py" refused "$work"
	'
	# The options of the node, as a service started now has them.
	(
		set -a
		. /run/environment.d/shirudo.conf
		set +a
		exec java -cp "$SHIRUDO_TEST_FIXTURES_DIR/idle-shield.jar" \
			shirudo.test.Sleep >"$work/jvm.log" 2>&1
	) &
	JVM=$!
	test_expect_success 'a JVM started with the options runs the restored shield and not the revoked one' '
		i=0 &&
		until grep -qx "idle shield many-019 installed" "$work/jvm.log"; do
			i=$((i + 1)) && [ $i -lt 120 ] && sleep 0.5 || exit 1
		done &&
		grep -qx "shirudo agent: started from /run/shirudo-java" "$work/jvm.log" &&
		sleep 2 &&
		! grep -q "^idle shield many-020 " "$work/jvm.log" ||
		{ cat "$work/jvm.log" >&2; false; }
	'
	;;
*)
	test_expect_success 'the test knows the boot it runs in' 'false'
	;;
esac
test_done

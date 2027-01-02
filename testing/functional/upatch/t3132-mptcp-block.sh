#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3132 -- the CVE-2026-98432 mitigation of upatches/kernel-cve, driven
# by the shipped probe: an MPTCP socket is refused to a user task while
# the mitigation is loaded, and a plain TCP socket is not. The probe
# creates an MPTCP socket before the load and after the unload where the
# kernel has MPTCP.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=cve-2026-98432-mptcp-block
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
PROBE="$FIXTURES/cve-2026-98432-mptcp-probe.py"
PIN="/run/shirudo/bpffs/upatches/$NAME/link"

restore() {
	if [ -e "$PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || true
	fi
	rm -f "/var/lib/shirudo/upatches/$NAME.upatch"
}
trap restore EXIT

[ -s "$LOAD" ] || test_skip_all "missing mptcp-block fixture"
[ -s "$UNLOAD" ] || test_skip_all "missing mptcp-block unload fixture"
[ -s "$PROBE" ] || test_skip_all "missing CVE-2026-98432 probe"

probe() {
	python3 "$PROBE" </dev/null
}

# The probe prints OPEN, BLOCKED or UNSUPPORTED. The kernel calls the
# hook before it looks the protocol up, so the mitigation answers BLOCKED
# on a kernel without MPTCP too. Only OPEN before the load shows that it
# takes MPTCP away. kernel-ci.conf enables MPTCP; a test kernel built
# before that prints UNSUPPORTED.
BEFORE=$(probe) || BEFORE=failed

if [ "$BEFORE" = UNSUPPORTED ]; then
	echo "# no MPTCP here; the case before the load is not run"
else
	test_expect_success 'a user task creates an MPTCP socket before the load' '
		[ "$BEFORE" = OPEN ]
	'
fi

test_expect_success 'the mitigation loads' '
	"$SHIRUDO_BIN" upatch load "$LOAD" >/dev/null 2>&1 &&
	[ -e "$PIN" ]
'

test_expect_success 'an MPTCP socket is refused while the mitigation is loaded' '
	[ "$(probe)" = BLOCKED ]
'

test_expect_success 'a plain TCP socket is still created' '
	python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP).close()"
'

test_expect_success 'the unload brings back the answer from before the load' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 &&
	[ ! -e "$PIN" ] &&
	[ "$(probe)" = "$BEFORE" ]
'

test_done

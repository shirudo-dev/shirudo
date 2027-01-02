#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t9135 -- a node with a TPM whose next boot is of the images with
# tpm.mode = none, over a /var without a trace of the boots before. The
# TPM is still there and holds the index of the register, and init locks
# the node on that alone: enforcement is up, status reports tampered and no
# other command runs. Root cannot remove the index. A boot of the images
# with tpm.mode = required ends the lock.
#
# The initrd's seed takes the place of another UKI and of an fstab with
# another /var: it reads what the test leaves in /var/tmp before init runs.
#
# end2end/host.sh runs it on the host against a fresh edge node it boots
# with TEST_VM_TPM=leave.

cd "$(dirname "$0")/.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
E2E=${E2E:-$REPO/build/test-vm/end2end}
RUNTIME=/usr/local/bin/shirudo-runtime
EVENTLOG=/var/lib/shirudo/eventlog
INDEX=0x01818e00

[ -n "${END2END_KEYS-}" ] ||
	test_skip_all "end2end/host.sh runs it on a node that leaves its TPM"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
. ./end2end/node-lib.sh
. ./end2end/pipeline-lib.sh
node_wait edge 0 || test_skip_all "the node that leaves its TPM is not up"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

index_defined() {
	on edge "tpm2_nvreadpublic $INDEX" >&2
}

# refused <command>: the locked node's shirudo fails and names the lock.
refused() {
	rc=0
	on edge "$RUNTIME $1" >"$W/refused" 2>&1 || rc=$?
	cat "$W/refused" >&2
	test "$rc" = 1 &&
	grep -q "refused: tpm.mode is none on a target that booted with a TPM" \
		"$W/refused"
}

test_expect_success 'the node boots with its register in the TPM' '
	status_is tpm.json "s[\"status\"] == \"ok\"" \
		"t[\"mode\"] == \"required\"" "t[\"rollback\"] is False" \
		"t[\"bound_in\"] == \"initrd\"" "t[\"nv_name\"]" &&
	on edge "grep -q \"\\\"nv_name\\\":\\\"\" $EVENTLOG" &&
	index_defined
'

test_expect_success 'a boot with tpm.mode = none over a fresh /var is locked by the index' '
	on edge "touch /var/tmp/shirudo-test-no-tpm /var/tmp/shirudo-test-fresh-state" &&
	reboot_node &&
	on edge "test -c /dev/tpmrm0" &&
	on edge "! grep -q \"\\\"nv_name\\\":\\\"\" $EVENTLOG" &&
	status_is left.json "s[\"status\"] == \"tampered\"" \
		"s[\"lsm_attached\"] is True" "t[\"mode\"] == \"none\"" \
		"t[\"rollback\"] is True" "t[\"bound_in\"] == \"initrd\"" \
		"t[\"nv_name\"] is None" "\"TPM\" in s[\"reason\"]" &&
	on edge "journalctl -b -u shirudo-initrd.service --no-pager -o cat" \
		>"$W/journal" &&
	grep -q "^init: tpm.mode is none, but the TPM holds register $INDEX of a boot with tpm.mode = required" \
		"$W/journal" &&
	! grep -q "records a boot with a TPM" "$W/journal"
'

test_expect_success 'the locked node runs status and image status alone' '
	on edge "$RUNTIME image status" >&2 &&
	refused "bpm tree sync" &&
	refused "image update /var/lib/shirudo/images/config-edge"
'

# The guard counts what it refuses, which tells it from a TPM that wants an
# authorization.
test_expect_success 'root cannot remove the index from the TPM' '
	on edge "! tpm2_nvundefine -C o $INDEX" >&2 &&
	on edge "! tpm2_clear -c l" >&2 &&
	index_defined &&
	status_is guard.json "s[\"status\"] == \"tampered\"" &&
	python3 - "$W/left.json" "$W/guard.json" <<-\PY
	import json, sys
	a, b = (json.load(open(f))["tamper_attempts"] for f in sys.argv[1:])
	print(a, b, file=sys.stderr)
	assert b["total"] >= a["total"] + 2
	PY
'

test_expect_success 'a boot with tpm.mode = required ends the lock' '
	reboot_node &&
	status_is back.json "s[\"status\"] == \"ok\"" \
		"t[\"mode\"] == \"required\"" "t[\"rollback\"] is False" \
		"t[\"bound_in\"] == \"initrd\"" "t[\"nv_name\"]" \
		"t[\"chain_matches_eventlog\"] is True" &&
	on edge "$RUNTIME image update /var/lib/shirudo/images/config-edge" >&2
'

test_done

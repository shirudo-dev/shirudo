#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t4011 -- the pre-flight of init passes tpm2_reachable only when a TPM
# answers a command on the configured TCTI: a device that does not exist,
# a device that is no TPM and a command that never answers fail it.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

SHIRUDO=${SHIRUDO:-../shirudo}
SIM=$(pwd)/helper/tpmsim-cmd
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
W=$(mktemp -d) || exit 1
trap 'rm -rf "$W"' EXIT

# Prints the result and the detail of tpm2_reachable with the TCTI $1.
# The other checks fail on a build host, and init with them.
tpm_check() {
	SHIRUDO_TPM_TCTI=$1 $SHIRUDO init --check-only --json \
		>"$W/preflight.json" 2>"$W/err" || true
	python3 -c '
import json, sys
for c in json.load(open(sys.argv[1], encoding="utf-8"))["checks"]:
    if c["name"] == "tpm2_reachable":
        print(c["result"] + ": " + c["detail"])
' "$W/preflight.json"
}

test_expect_success 'a TPM device that does not exist fails the check, with the reason' '
	tpm_check "device:$W/no-tpm" >"$W/out" &&
	grep -qF "fail: device:$W/no-tpm: No such file or directory" "$W/out"
'

test_expect_success 'a device that is no TPM fails the check' '
	tpm_check device:/dev/null >"$W/out" &&
	grep -q "^fail: device:/dev/null: " "$W/out"
'

test_expect_success 'a TPM that sends no response fails the check' '
	tpm_check "cmd:exec true" >"$W/out" &&
	grep -q "^fail: cmd:exec true: " "$W/out"
'

if [ -x "$SIM" ]; then
	test_expect_success 'a TPM that answers passes the check' '
		tpm_check "cmd:exec $SIM $W/tpm" >"$W/out" &&
		grep -qxF "ok: cmd:exec $SIM $W/tpm" "$W/out"
	'
fi

test_done

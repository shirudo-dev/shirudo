#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# `shirudo backend` without a service: help, usage errors, a token file
# it refuses and a service that does not answer.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHIRUDO_BACKEND=$(realpath ../tools/shirudo-backend/shirudo-backend)
export SHIRUDO_BACKEND
[ -x "$SHIRUDO_BACKEND" ] || test_skip_all "shirudo-backend is not built"
W=$(mktemp -d)
# No session of the user who runs the test reaches a call here.
SHIRUDO_BACKEND_SESSION=$W/session.json
export SHIRUDO_BACKEND_SESSION
trap 'rm -rf "$W"' EXIT

# Whether the command after the status exits with it.
exits()
{
	want=$1
	shift
	rc=0
	"$@" || rc=$?
	[ "$rc" -eq "$want" ]
}

test_expect_success 'backend lists its subcommands' '
	$S backend --help >"$W/help" 2>&1 &&
	grep -q "^usage: shirudo backend <subcommand>" "$W/help" &&
	$S backend --list-cmds >"$W/cmds" &&
	grep -qx health "$W/cmds" &&
	exits 2 $S backend 2>/dev/null &&
	exits 2 $S backend helth 2>"$W/err" &&
	grep -q "is not a known subcommand" "$W/err"
'

test_expect_success 'health takes a service and no token' '
	$S backend health --help >"$W/help" 2>&1 &&
	grep -q "^usage: shirudo backend health" "$W/help" &&
	exits 2 $S backend health 2>"$W/err" &&
	grep -q "backend health: takes --service <url>" "$W/err" &&
	exits 2 $S backend health --service https://127.0.0.1:1 \
		--token-file "$W/token" 2>/dev/null &&
	exits 2 $S backend health --service https://127.0.0.1:1 \
		extra 2>"$W/err" &&
	grep -q "unexpected argument" "$W/err"
'

test_expect_success 'a service that does not answer fails the call' '
	exits 1 $S backend health --service https://127.0.0.1:1 \
		>"$W/out" 2>"$W/err" &&
	test ! -s "$W/out" &&
	grep -q "backend health: the service at https://127.0.0.1:1 gave no reply" \
		"$W/err" &&
	exits 1 $S backend health --service http://127.0.0.1:1 \
		2>"$W/err" &&
	grep -q "its URL is not an https URL" "$W/err"
'

test_done

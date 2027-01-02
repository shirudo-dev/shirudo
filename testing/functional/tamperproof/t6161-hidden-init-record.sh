#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t6161 -- a run of init that is shown no record of this boot, by another
# boot's ID bound over /proc in a namespace of root's, does not replace
# the register that is written: it refuses, the register keeps its name
# and value, and no record reaches the eventlog.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v unshare >/dev/null 2>&1 || test_skip_all "no unshare"
EVENTLOG=/var/lib/shirudo/eventlog
RUNTIME=$(runtime_binary)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

# What status says of the target and its register, one value a line.
register() {
	"$SHIRUDO_BIN" status --json 2>/dev/null | python3 -c '
import json, sys
raw = sys.stdin.read()
s = json.loads(raw[raw.find("{"):])
t = s["tpm"]
print(s["status"])
for key in ("nv_name", "chain", "register_bound", "init_records",
            "register_rebound", "bound_in", "chain_matches_eventlog"):
    print(key, t[key])
'
}

register >"$W/before"
lines=$(wc -l <"$EVENTLOG")
echo 00000000-0000-0000-0000-000000000000 >"$W/boot_id"

test_expect_success 'the register is bound and on record' '
	cat "$W/before" >&2 &&
	grep -qx "register_bound True" "$W/before" &&
	grep -qx "chain_matches_eventlog True" "$W/before"
'
test_expect_success 'init without a record of this boot refuses to bind another register' '
	rc=0 &&
	unshare -m sh -c "mount --bind \"$W/boot_id\" /proc/sys/kernel/random/boot_id &&
		exec \"$RUNTIME\" init" >"$W/out" 2>&1 || rc=$? &&
	cat "$W/out" >&2 &&
	[ "$rc" != 0 ] &&
	grep -q "written this boot without a record; not binding another before the next" \
		"$W/out" &&
	grep -q "^init: the register and this boot.s record of it do not match; refusing to bind another before the next .* (tampered)" \
		"$W/out" &&
	! grep -q "rebinding it" "$W/out"
'
test_expect_success 'the register and the eventlog are what they were' '
	register >"$W/after" &&
	cat "$W/after" >&2 &&
	cmp "$W/before" "$W/after" &&
	[ "$(wc -l <"$EVENTLOG")" = "$lines" ] &&
	! grep -q "\"boot_id\":\"00000000-0000-0000-0000-000000000000\"" "$EVENTLOG"
'
test_expect_success 'a plain re-run of init still reuses the register' '
	"$SHIRUDO_BIN" init >"$W/rerun" 2>&1 &&
	grep -q "register already bound this boot; chain unchanged" "$W/rerun" &&
	register >"$W/rerun.status" &&
	cmp "$W/before" "$W/rerun.status"
'
test_done

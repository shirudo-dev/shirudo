#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3121 -- klp upatches: a load hands the kernel the livepatch module built
# for it, which then patches /proc/cmdline, and measures a klp_load; a
# second klp load replaces the first, whose unload is measured and whose
# module and archive go; root cannot disable or force the livepatch
# through sysfs; a re-run of init adopts it; an unload takes it out
# again. A livepatch that does not replace, one with
# no build for the running kernel and one whose module the pinned klp
# signer did not sign are refused and leave nothing behind.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
F="$FIXTURES/shirudo-test-klp"
EVENTLOG=/var/lib/shirudo/eventlog
LP=/sys/kernel/livepatch

for f in a b noreplace other badsigner a.unload b.unload; do
	[ -s "$F-$f.upatch" ] || test_skip_all "missing fixture $F-$f.upatch"
done
[ -d "$LP" ] || test_skip_all "the kernel has no livepatch support"

restore() {
	for f in a b; do
		"$SHIRUDO_BIN" upatch unload "$F-$f.unload.upatch" \
			>/dev/null 2>&1 || true
	done
}
trap restore EXIT HUP INT TERM

# The type, upatch name and reason of the record n lines from the end.
event() {
	tail -n "$1" "$EVENTLOG" | head -n 1 | python3 -c '
import json, sys
r = json.loads(sys.stdin.read())
print(r["type"], r.get("upatch", {}).get("name", ""), r.get("reason", "-"))'
}

load_category() {
	"$SHIRUDO_BIN" upatch load "$1" --report=- 2>/dev/null |
		report_field category
}

patched() {
	grep -qx "shirudo klp test $1" /proc/cmdline
}

loaded() {
	"$SHIRUDO_BIN" upatch list --json | python3 -c "
import json, sys
u = [x for x in json.load(sys.stdin)[\"upatches\"] if x[\"name\"] == sys.argv[1]]
assert u and u[0][\"loaded\"] and u[0][\"payload_type\"] == \"klp\", u
" "$1"
}

test_expect_success 'a klp load patches the kernel and measures a klp_load' '
	"$SHIRUDO_BIN" upatch load "$F-a.upatch" >/dev/null 2>&1 &&
	patched a &&
	[ "$(cat $LP/shirudo_klp_test_a/enabled)" = 1 ] &&
	[ "$(event 1)" = "klp_load shirudo-test-klp-a -" ] &&
	loaded shirudo-test-klp-a &&
	"$SHIRUDO_BIN" status | grep -q "shirudo-test-klp-a"
'

test_expect_success 'a second klp load replaces the first and unloads it' '
	"$SHIRUDO_BIN" upatch load "$F-b.upatch" >/dev/null 2>&1 &&
	patched b &&
	[ "$(event 2)" = "klp_load shirudo-test-klp-b -" ] &&
	[ "$(event 1)" = "klp_unload shirudo-test-klp-a klp_replace" ] &&
	[ ! -e $LP/shirudo_klp_test_a ] &&
	[ ! -e /sys/module/shirudo_klp_test_a ] &&
	[ ! -e /var/lib/shirudo/upatches/shirudo-test-klp-a.upatch ] &&
	loaded shirudo-test-klp-b
'

counter() {
	"$SHIRUDO_BIN" status --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["integrity_attempts"]["counters"][sys.argv[1]])' "$1"
}

test_expect_success 'root cannot disable or force the loaded livepatch' '
	now=$(counter Livepatch) &&
	! sh -c "echo 0 >$LP/shirudo_klp_test_b/enabled" 2>/dev/null &&
	! sh -c "echo 1 >$LP/shirudo_klp_test_b/force" 2>/dev/null &&
	[ "$(counter Livepatch)" -ge $((now + 2)) ] &&
	[ "$(cat $LP/shirudo_klp_test_b/enabled)" = 1 ] &&
	patched b
'

test_expect_success 'a re-run of init adopts the loaded livepatch' '
	before=$(wc -l <"$EVENTLOG") &&
	"$SHIRUDO_BIN" init >/dev/null 2>&1 &&
	[ "$(wc -l <"$EVENTLOG")" = "$before" ] &&
	patched b
'

test_expect_success 'a livepatch that does not replace is refused' '
	[ "$(load_category "$F-noreplace.upatch")" = parser_rejected ] &&
	[ ! -e $LP/shirudo_klp_test_noreplace ] &&
	[ ! -e /sys/module/shirudo_klp_test_noreplace ] &&
	patched b
'

test_expect_success 'a klp upatch without a build for this kernel is refused' '
	before=$(wc -l <"$EVENTLOG") &&
	[ "$(load_category "$F-other.upatch")" = kernel_mismatch ] &&
	[ "$(wc -l <"$EVENTLOG")" = "$before" ] &&
	[ ! -e /var/lib/shirudo/upatches/shirudo-test-klp-other.upatch ]
'

test_expect_success 'a module the pinned klp signer did not sign is refused' '
	[ "$(load_category "$F-badsigner.upatch")" = signature_rejected ] &&
	[ ! -e /var/lib/shirudo/upatches/shirudo-test-klp-badsigner.upatch ] &&
	patched b
'

test_expect_success 'the directive of a replaced klp upatch finds it unloaded' '
	"$SHIRUDO_BIN" upatch unload "$F-a.unload.upatch" --report=- \
		2>/dev/null | report_field category | grep -qx already_unloaded
'

test_expect_success 'an unload takes the livepatch out and measures it' '
	"$SHIRUDO_BIN" upatch unload "$F-b.unload.upatch" >/dev/null 2>&1 &&
	! grep -q "shirudo klp test" /proc/cmdline &&
	[ ! -e $LP/shirudo_klp_test_b ] &&
	[ ! -e /sys/module/shirudo_klp_test_b ] &&
	[ "$(event 1)" = "klp_unload shirudo-test-klp-b -" ] &&
	[ ! -e /var/lib/shirudo/upatches/shirudo-test-klp-b.upatch ]
'

test_expect_success 'the register still folds from the records' '
	"$SHIRUDO_BIN" upatch load "$F-a.upatch" >/dev/null 2>&1 &&
	"$SHIRUDO_BIN" upatch unload "$F-a.unload.upatch" >/dev/null 2>&1 &&
	! "$SHIRUDO_BIN" status 2>/dev/null | grep -qi tampered
'

test_done

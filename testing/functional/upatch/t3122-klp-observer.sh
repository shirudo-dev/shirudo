#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3122 -- a BPF upatch built with --attach-module watches a livepatch:
# its load is refused while the livepatch module is not loaded; once the
# klp upatch is, its fentry and fexit programs attach to the livepatch's
# function in that module, see each read of /proc/cmdline the livepatch
# answers; while it is loaded, the livepatch is not unloaded and not
# replaced, both refused as module_in_use before anything changes; an
# unload of the observer and then of the livepatch takes both out.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
F="$FIXTURES/shirudo-test-klp"
NAME=shirudo-test-klp-a-observer
DIR="/run/shirudo/bpffs/upatches/$NAME"
WORK=$(mktemp -d)

for f in a a.unload b a-observer a-observer.unload; do
	[ -s "$F-$f.upatch" ] || test_skip_all "missing fixture $F-$f.upatch"
done
[ -d /sys/kernel/livepatch ] || test_skip_all "the kernel has no livepatch support"

restore() {
	"$SHIRUDO_BIN" upatch unload "$F-a-observer.unload.upatch" >/dev/null 2>&1
	"$SHIRUDO_BIN" upatch unload "$F-a.unload.upatch" >/dev/null 2>&1
	rm -rf "$WORK"
}
trap restore EXIT HUP INT TERM

load_category() {
	"$SHIRUDO_BIN" upatch load "$1" --report=- 2>/dev/null |
		report_field category
}

test_expect_success 'the observer is refused while its module is not loaded' '
	[ ! -e /sys/module/shirudo_klp_test_a ] &&
	[ "$(load_category "$F-a-observer.upatch")" = attach_target_missing ] &&
	[ ! -e "$DIR" ] &&
	[ ! -e /var/lib/shirudo/upatches/$NAME.upatch ]
'

test_expect_success 'the observer attaches in the livepatch module' '
	"$SHIRUDO_BIN" upatch load "$F-a.upatch" >/dev/null 2>&1 &&
	"$SHIRUDO_BIN" upatch load "$F-a-observer.upatch" >"$WORK/load.log" 2>&1 &&
	grep -q "program 0 (fentry) pinned at $DIR/link_0" "$WORK/load.log" &&
	grep -q "program 1 (fexit) pinned at $DIR/link_1" "$WORK/load.log" &&
	"$SHIRUDO_BIN" upatch get "$NAME" --json >"$WORK/get.json" &&
	python3 - "$WORK/get.json" <<-PY
	import json, sys
	upatch = json.load(open(sys.argv[1]))["upatch"]
	assert sorted(p["location"] for p in upatch["programs"]) == \
	    ["fentry/shirudo_klp_test_a_show",
	     "fexit/shirudo_klp_test_a_show"], upatch
	PY
'

test_expect_success 'it sees each read the livepatch answers' '
	for i in 1 2 3; do
		grep -qx "shirudo klp test a" /proc/cmdline || return 1
	done &&
	"$SHIRUDO_BIN" upatch get "$NAME" --json >"$WORK/get.json" &&
	python3 - "$WORK/get.json" <<-PY
	import json, sys
	maps = json.load(open(sys.argv[1]))["upatch"]["maps"]
	seen = next(m for m in maps if m["name"] == "seen")
	values = {int(e["key"]): int(str(e["value"]), 0)
	          for e in seen["entries"]}
	assert values[0] >= 3 and values[1] == values[0], values
	PY
'

unload_category() {
	"$SHIRUDO_BIN" upatch unload "$1" --report=- 2>/dev/null |
		report_field category
}

test_expect_success 'the livepatch stays while the observer watches it' '
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	[ "$(unload_category "$F-a.unload.upatch")" = module_in_use ] &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$before" ] &&
	[ "$(cat /sys/kernel/livepatch/shirudo_klp_test_a/enabled)" = 1 ] &&
	[ -e /var/lib/shirudo/upatches/shirudo-test-klp-a.upatch ]
'

test_expect_success 'a livepatch that would replace it is refused' '
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	[ "$(load_category "$F-b.upatch")" = module_in_use ] &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$before" ] &&
	[ ! -e /sys/module/shirudo_klp_test_b ] &&
	grep -qx "shirudo klp test a" /proc/cmdline
'

test_expect_success 'the observer and then the livepatch unload' '
	"$SHIRUDO_BIN" upatch unload "$F-a-observer.unload.upatch" >/dev/null 2>&1 &&
	[ ! -e "$DIR" ] &&
	"$SHIRUDO_BIN" upatch unload "$F-a.unload.upatch" >/dev/null 2>&1 &&
	[ ! -e /sys/module/shirudo_klp_test_a ] &&
	! grep -q "shirudo klp test" /proc/cmdline
'

test_done

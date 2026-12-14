#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t5108 -- a upatch with a uprobe and a policy label on a file of the root
# disk, restored by the next boot. The initrd has no file at that path, so
# the restore reads the root file system below it: init completes, and the
# probe and the label are in the file that is there at boot, one renamed
# over the loaded one included. A second upatch leaves its links to the
# plan of its attach script, which names files of the root disk as well:
# the boot puts them into the file of their build and completes, and it
# leaves out with a warning a link that has no file and one that its file
# refuses, neither of which asks to be skipped. `status` lists the file
# that refuses under BinariesCovered, and the first reconcile pass records
# the refusal and attaches the link whose file arrived.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
: "${SHIRUDO_TEST_FIXTURES_DIR:?signed upatch fixtures are required}"
: "${SHIRUDO_TEST_RESULTS:?results that outlive the reboot are required}"
NAME=root-targets
LOAD=$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-$NAME.upatch
UNLOAD=$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-$NAME.unload.upatch
TARGET=/usr/local/lib/shirudo-test/uprobe-target
PIN=/run/shirudo/bpffs/upatches/$NAME/link
PLAN=shirudo-test-uprobe-plan-root
PLAN_LOAD=$SHIRUDO_TEST_FIXTURES_DIR/$PLAN.upatch
PLAN_UNLOAD=$SHIRUDO_TEST_FIXTURES_DIR/$PLAN.unload.upatch
PLAN_PIN=/run/shirudo/bpffs/upatches/$PLAN
# The directory the plan of that fixture reads.
PLAN_DIR=/usr/local/lib/shirudo-test/uprobe-plan
BUILD=$SHIRUDO_TEST_FIXTURES_DIR/shirudo-test-uprobe-target
EVENTLOG=/var/lib/shirudo/eventlog
work=$SHIRUDO_TEST_RESULTS/restore-root-targets
mkdir -p "$work"
[ -s "$LOAD" ] || test_skip_all "missing root-targets fixture"
[ -s "$UNLOAD" ] || test_skip_all "missing root-targets unload fixture"
[ -s "$PLAN_LOAD" ] || test_skip_all "missing uprobe-plan-root fixture"
[ -s "$PLAN_UNLOAD" ] || test_skip_all "missing uprobe-plan-root unload fixture"

# hits <upatch>: the entries of its hits map. For root-targets, the calls
# the probe counted, then those of a task the label marks; for the plan's
# upatch, the calls of on_call, the cookie of the last one and the returns.
hits() {
	"$SHIRUDO_BIN" upatch get "$1" --json >"$work/get.json" &&
	python3 - "$work/get.json" <<'PY'
import json
import sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
hits = next(m for m in doc["upatch"]["maps"] if m["name"] == "hits")
print(*(int(entry["value"], 0) for entry in hits["entries"]))
PY
}

plan_links() {
	find "$PLAN_PIN" -maxdepth 1 -name 'uprobe_link_*' | wc -l
}

# The link_refused records of the plan's upatch.
refusals() {
	grep "\"type\":\"link_refused\"" "$EVENTLOG" | grep -c "\"name\":\"$PLAN\""
}

case ${SHIRUDO_TEST_BOOT:-1} in
1)
	mkdir -p "${TARGET%/*}" "$PLAN_DIR"
	cp "$BUILD" "$TARGET"
	test_expect_success 'a load probes and labels a file of the root disk' '
		"$SHIRUDO_BIN" upatch load "$LOAD" &&
		[ -e "$PIN" ] &&
		"$TARGET" &&
		[ "$(hits "$NAME")" = "1 1" ]
	'
	test_expect_success 'a copy renamed over the file runs without both' '
		cp "$TARGET" "$TARGET.new" &&
		mv "$TARGET.new" "$TARGET" &&
		"$TARGET" &&
		[ "$(hits "$NAME")" = "1 1" ]
	'
	test_expect_success 'a load puts the links of a plan into a file of the root disk' '
		cp "$BUILD" "$PLAN_DIR/target" &&
		"$SHIRUDO_BIN" upatch load "$PLAN_LOAD" &&
		[ "$(plan_links)" = 2 ] &&
		"$PLAN_DIR/target" &&
		[ "$(hits "$PLAN")" = "1 42 1" ]
	'
	test_expect_success 'its plan gains a link without a file and one that its file refuses' '
		cp "$BUILD" "$PLAN_DIR/strict" &&
		cp "$BUILD" "$PLAN_DIR/mismatch" &&
		"$SHIRUDO_BIN" upatch plan "$PLAN" >"$work/plan" &&
		grep -q "^Uprobe links (4):" "$work/plan"
	'
	;;
2)
	restore() {
		"$SHIRUDO_BIN" upatch unload "$PLAN_UNLOAD" >/dev/null 2>&1 || true
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || true
		rm -rf "${TARGET%/*}"
	}
	trap restore EXIT HUP INT TERM
	test_expect_success 'the boot restored the upatch from the initrd' '
		"$SHIRUDO_BIN" status --json >"$work/status.json" &&
		python3 - "$work/status.json" <<'"'"'PY'"'"' &&
import json
import sys
status = json.load(open(sys.argv[1], encoding="utf-8"))
assert status["tpm"]["bound_in"] == "initrd", status["tpm"]
PY
		[ -e "$PIN" ]
	'
	test_expect_success 'the probe and the label are in the file the boot found' '
		"$TARGET" &&
		[ "$(hits "$NAME")" = "1 1" ]
	'
	test_expect_success 'the links of the plan are in the file of the root disk' '
		[ "$(plan_links)" = 2 ] &&
		"$PLAN_DIR/target" &&
		[ "$(hits "$PLAN")" = "1 42 1" ]
	'
	test_expect_success 'the boot left out a link without a file and one that its file refuses' '
		journalctl -b -u shirudo-initrd.service --no-pager \
			>"$work/journal" 2>/dev/null &&
		grep -qF "uprobe: on_call stays out of $PLAN_DIR/wanted until a reconcile pass finds the build of its link there" \
			"$work/journal" &&
		grep -F "uprobe: on_call stays out of $PLAN_DIR/mismatch at offset 0x" \
			"$work/journal" |
			grep -qF "and the next reconcile pass records the refusal: the file does not hold what the link expects at its offset" &&
		[ "$(refusals)" = 0 ]
	'
	test_expect_success 'status lists the file that refuses its link' '
		"$SHIRUDO_BIN" status |
			grep -q "BinariesCovered *WARN .*$PLAN on $PLAN_DIR/mismatch (refuses a link of its plan)"
	'
	test_expect_success 'the first pass records the refusal and attaches the link whose file arrived' '
		cp "$BUILD" "$PLAN_DIR/wanted" &&
		"$SHIRUDO_BIN" upatch reconcile &&
		[ "$(refusals)" = 1 ] &&
		[ "$(plan_links)" = 3 ] &&
		"$PLAN_DIR/wanted" &&
		[ "$(hits "$PLAN")" = "2 43 1" ]
	'
	;;
*)
	test_expect_success 'the test knows the boot it runs in' 'false'
	;;
esac
test_done

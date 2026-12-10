#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3122 -- a load is refused when the orders its tcx programs sign and
# those of the loaded upatches form a cycle. Both upatches are built from
# testing/fixtures/tcx-order.bpf.c, and each runs its tcx_in before the
# tcx programs of the other: either loads alone, since an order about a
# upatch that is not loaded says nothing, and the second one is refused
# whichever it is, with no device in any plan.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
B=/run/shirudo/bpffs/upatches
FIRST=shirudo-test-tcx-order-a
SECOND=shirudo-test-tcx-order-b
for name in "$FIRST" "$SECOND"; do
	[ -s "$FIXTURES/$name.upatch" ] ||
		test_skip_all "tcx order fixture unavailable"
done

load() {
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$1.upatch" --no-precheck
}

unload() {
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$1.unload.upatch" --no-precheck
}

# refused <upatch>: its load fails for the cycle, before anything is
# pinned or measured.
refused() {
	events=$(wc -l </var/lib/shirudo/eventlog) || return 1
	status=0
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$1.upatch" --no-precheck \
		--report=- >"$WORK/report" 2>"$WORK/err" || status=$?
	[ "$status" = 1 ] &&
	[ "$(report_field phase <"$WORK/report")" = attach_plan ] &&
	[ "$(report_field category <"$WORK/report")" = tcx_order_cycle ] &&
	grep -q "the tcx orders of $1 and of the loaded upatches form a cycle" \
		"$WORK/err" &&
	[ ! -e "$B/$1" ] &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$events" ]
}

WORK=$(mktemp -d)
cleanup() {
	for name in "$FIRST" "$SECOND"; do
		unload "$name" >/dev/null 2>&1 || true
	done
}
trap 'cleanup; rm -rf "$WORK"' EXIT

test_order_success() {
	cleanup
	test_expect_success "$@"
	cleanup
}

test_order_success 'an order about a upatch that is not loaded refuses nothing' '
	load "$FIRST" &&
	[ -e "$B/$FIRST/tcx_prog_0" ] &&
	unload "$FIRST" &&
	load "$SECOND" &&
	[ -e "$B/$SECOND/tcx_prog_0" ] &&
	"$SHIRUDO_BIN" status --check
'

test_order_success 'the second of two upatches that each run before the other is refused' '
	load "$FIRST" &&
	refused "$SECOND" &&
	"$SHIRUDO_BIN" status --check &&
	unload "$FIRST" &&
	load "$SECOND" &&
	refused "$FIRST" &&
	[ -e "$B/$SECOND/tcx_prog_0" ] &&
	"$SHIRUDO_BIN" status --check
'

test_done

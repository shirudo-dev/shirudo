#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3122 -- the orders tcx programs sign among upatches. The upatches are
# built from testing/fixtures/tcx-order.bpf.c. Two of them each run their
# tcx_in before the tcx programs of the other: either loads alone, since
# an order about a upatch that is not loaded says nothing, and the second
# one is refused for the cycle whichever it is, with no device in any
# plan. A third runs its tcx_in before the programs of a upatch whose name
# sorts first: its link goes before that upatch's, and a load or an unload
# creates again the links of other upatches whose place it changes.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
H=./helper/test-tcx
B=/run/shirudo/bpffs/upatches
FIRST=shirudo-test-tcx-order-a
SECOND=shirudo-test-tcx-order-b
AHEAD=shirudo-test-tcx-order-c
PLAIN_A=shirudo-test-tcx-a
PLAIN_B=shirudo-test-tcx-b
[ -x "$H" ] || test_skip_all "tcx helper unavailable"
command -v ip >/dev/null 2>&1 || test_skip_all "ip unavailable"
for name in "$FIRST" "$SECOND" "$AHEAD" "$PLAIN_A" "$PLAIN_B"; do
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

# The program upatch $1 runs through its first link, which is tcx_in.
first_program() {
	"$SHIRUDO_BIN" upatch get "$1" --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["upatch"]["prog_id"])
'
}

# moved <upatch> <file>: the journal lines in the file say that the tcx_in
# link of the upatch was created again on tcxt0, once.
moved() {
	[ "$(grep -c "tcx/ingress: upatch=$1 moved to its place in the chain of device=tcxt0 " "$2")" = 1 ]
}

WORK=$(mktemp -d)
cleanup() {
	for name in "$FIRST" "$SECOND" "$AHEAD" "$PLAIN_A" "$PLAIN_B"; do
		unload "$name" >/dev/null 2>&1 || true
	done
	ip link del tcxt0 >/dev/null 2>&1 || true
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

test_order_success 'an order puts a link before the links of a upatch whose name sorts first' '
	ip link add tcxt0 type veth peer name tcxp0 && ip link set tcxt0 up &&
	load "$PLAIN_A" &&
	out=$("$H" chain tcxt0 egress) && [ -n "$out" ] &&
	load "$AHEAD" 2>"$WORK/err" &&
	a=$(first_program "$PLAIN_A") && c=$(first_program "$AHEAD") &&
	[ "$("$H" chain tcxt0 ingress)" = "$c $a" ] &&
	case $("$H" chain tcxt0 egress) in "$out "*) ;; *) false ;; esac &&
	! grep -q "moved to its place" "$WORK/err" &&
	unload "$PLAIN_A" && load "$PLAIN_A" 2>"$WORK/err" &&
	a=$(first_program "$PLAIN_A") &&
	[ "$("$H" chain tcxt0 ingress)" = "$c $a" ] &&
	! grep -q "moved to its place" "$WORK/err" &&
	"$SHIRUDO_BIN" status --check
'

test_order_success 'a load and an unload create again the links whose place they change' '
	ip link add tcxt0 type veth peer name tcxp0 && ip link set tcxt0 up &&
	load "$PLAIN_A" && load "$PLAIN_B" &&
	a=$(first_program "$PLAIN_A") && b=$(first_program "$PLAIN_B") &&
	[ "$("$H" chain tcxt0 ingress)" = "$a $b" ] &&
	out=$("$H" chain tcxt0 egress) &&
	events=$(wc -l </var/lib/shirudo/eventlog) &&
	load "$AHEAD" 2>"$WORK/err" &&
	c=$(first_program "$AHEAD") &&
	[ "$("$H" chain tcxt0 ingress)" = "$b $c $a" ] &&
	moved "$PLAIN_B" "$WORK/err" && ! moved "$PLAIN_A" "$WORK/err" &&
	case $("$H" chain tcxt0 egress) in "$out "*) ;; *) false ;; esac &&
	[ "$(first_program "$PLAIN_B")" = "$b" ] &&
	[ "$(ls "$B/$PLAIN_B" | grep -c "^link_")" = 2 ] &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$((events + 1))" ] &&
	"$SHIRUDO_BIN" status --check &&
	"$SHIRUDO_BIN" upatch reconcile 2>"$WORK/err" &&
	! grep -q "moved to its place" "$WORK/err" &&
	[ "$("$H" chain tcxt0 ingress)" = "$b $c $a" ] &&
	unload "$AHEAD" 2>"$WORK/err" &&
	[ "$("$H" chain tcxt0 ingress)" = "$a $b" ] &&
	moved "$PLAIN_A" "$WORK/err" &&
	[ "$("$H" chain tcxt0 egress)" = "$out" ] &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$((events + 2))" ] &&
	"$SHIRUDO_BIN" status --check
'

test_done

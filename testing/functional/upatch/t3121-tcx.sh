#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3121 -- a load attaches a tcx program to the devices the plan of its
# attach script names, in the direction its section names, and at its
# place in the chain of each device: without a signed order, the programs
# of loaded upatches run in the order of the upatch names; t3122 has the
# signed orders. `upatch reconcile` attaches a device
# that appears, removes the link of one that is gone and keeps the link
# of one that left the namespace. The script of
# testing/fixtures/tcx-chain.lua names the veth ends called tcxt and a
# digit, not their peers, and both upatches are built from it.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
H=./helper/test-tcx
B=/run/shirudo/bpffs/upatches
FIRST=shirudo-test-tcx-a
SECOND=shirudo-test-tcx-b
[ -x "$H" ] || test_skip_all "tcx helper unavailable"
command -v ip >/dev/null 2>&1 || test_skip_all "ip unavailable"
for name in "$FIRST" "$SECOND"; do
	[ -s "$FIXTURES/$name.upatch" ] || test_skip_all "tcx fixture unavailable"
done

load() {
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$1.upatch" --no-precheck
}

unload() {
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$1.unload.upatch" --no-precheck
}

reconcile() {
	"$SHIRUDO_BIN" upatch reconcile
}

veth() {
	ip link add "$1" type veth peer name "$2"
}

# The program upatch $1 runs through its first link, which is tcx_in.
first_program() {
	"$SHIRUDO_BIN" upatch get "$1" --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["upatch"]["prog_id"])
'
}

objget_counter() {
	"$SHIRUDO_BIN" status --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["tamper_attempts"]["counters"]["ObjGet"])
'
}

cleanup() {
	for name in "$FIRST" "$SECOND"; do
		unload "$name" >/dev/null 2>&1 || true
	done
	for dev in tcxt0 tcxt1; do
		ip link del "$dev" >/dev/null 2>&1 || true
	done
	ip netns del tcx-test-a >/dev/null 2>&1 || true
}
trap cleanup EXIT

test_tcx_success() {
	cleanup
	test_expect_success "$@"
	cleanup
}

test_tcx_success 'a load attaches each program in the direction of its section' '
	veth tcxt0 tcxp0 && ip link set tcxt0 up &&
	load "$FIRST" &&
	[ -e "$B/$FIRST/tcx_prog_0" ] && [ -e "$B/$FIRST/tcx_prog_1" ] &&
	[ -e "$B/$FIRST/link_0" ] && [ -e "$B/$FIRST/link_1" ] &&
	[ ! -e "$B/$FIRST/link_2" ] &&
	in=$("$H" chain tcxt0 ingress) && out=$("$H" chain tcxt0 egress) &&
	[ "$in" = "$(first_program "$FIRST")" ] &&
	[ -n "$out" ] && [ "$out" != "$in" ] &&
	"$SHIRUDO_BIN" status | grep -q "tcx/ingress/tcxt0 (+1)" &&
	"$SHIRUDO_BIN" status --check &&
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	"$SHIRUDO_BIN" init &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$before" ] &&
	[ "$("$H" chain tcxt0 ingress)" = "$in" ] &&
	unload "$FIRST" &&
	[ ! -e "$B/$FIRST" ] &&
	[ -z "$("$H" chain tcxt0 ingress)" ] && [ -z "$("$H" chain tcxt0 egress)" ]
'

test_tcx_success 'the programs of two upatches run in the order of their names' '
	veth tcxt0 tcxp0 && ip link set tcxt0 up &&
	load "$SECOND" && load "$FIRST" &&
	a=$(first_program "$FIRST") && b=$(first_program "$SECOND") &&
	[ "$("$H" chain tcxt0 ingress)" = "$a $b" ] &&
	set -- $("$H" chain tcxt0 egress) && [ "$#" = 2 ] &&
	unload "$FIRST" &&
	[ "$("$H" chain tcxt0 ingress)" = "$b" ] &&
	load "$FIRST" &&
	a=$(first_program "$FIRST") &&
	[ "$("$H" chain tcxt0 ingress)" = "$a $b" ] &&
	"$SHIRUDO_BIN" status --check
'

test_tcx_success 'a device that appears is attached at its place, once' '
	load "$SECOND" && load "$FIRST" &&
	[ -e "$B/$FIRST/tcx_prog_0" ] && [ ! -e "$B/$FIRST/link_0" ] &&
	"$SHIRUDO_BIN" status | grep -q "tcx (waiting for a device)" &&
	veth tcxt0 tcxp0 && ip link set tcxt0 up &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN" &&
	[ "$(device_links "$FIRST")" = "tcx_in tcxt0 pending None not attached
tcx_out tcxt0 pending None not attached" ] &&
	reconcile &&
	a=$(first_program "$FIRST") && b=$(first_program "$SECOND") &&
	[ "$("$H" chain tcxt0 ingress)" = "$a $b" ] &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *OK" &&
	[ "$(device_links "$FIRST")" = "tcx_in tcxt0 attached 1 None
tcx_out tcxt0 attached 1 None" ] &&
	[ "$(device_links "$SECOND")" = "tcx_in tcxt0 attached 2 None
tcx_out tcxt0 attached 2 None" ] &&
	"$SHIRUDO_BIN" upatch get "$FIRST" | grep -q "^Device links (2):$" &&
	"$SHIRUDO_BIN" upatch get "$FIRST" |
		grep -q "^  tcx_in  *tcx/ingress  *tcxt0  *[0-9]*  *attached  *1  *none$" &&
	reconcile &&
	[ "$("$H" chain tcxt0 ingress)" = "$a $b" ] &&
	[ -e "$B/$FIRST/link_1" ] && [ ! -e "$B/$FIRST/link_2" ]
'

test_tcx_success 'a gone device loses its pins and one that left keeps them' '
	veth tcxt0 tcxp0 && veth tcxt1 tcxp1 &&
	load "$FIRST" &&
	[ -e "$B/$FIRST/link_3" ] &&
	ip link del tcxt1 &&
	reconcile &&
	[ "$(ls "$B/$FIRST" | grep -c "^link_")" = 2 ] &&
	index=$(cat /sys/class/net/tcxt0/ifindex) &&
	ip netns add tcx-test-a && ip link set tcxt0 netns tcx-test-a &&
	reconcile &&
	[ "$(ls "$B/$FIRST" | grep -c "^link_")" = 2 ] &&
	[ -n "$(ip netns exec tcx-test-a "$H" chain tcxt0 ingress)" ] &&
	"$SHIRUDO_BIN" status |
		grep -q "PlansApplied *OK .*$FIRST on ifindex $index (kept: its device left the namespace)" &&
	[ "$(device_links "$FIRST")" = "tcx_in None away None None
tcx_out None away None None" ] &&
	ip netns exec tcx-test-a ip link del tcxt0 &&
	reconcile &&
	[ "$(ls "$B/$FIRST" | grep -c "^link_")" = 0 ] &&
	[ -e "$B/$FIRST/tcx_prog_0" ]
'

test_tcx_success 'a task without runtime authority cannot take or change the chain' '
	veth tcxt0 tcxp0 && ip link set tcxt0 up &&
	load "$FIRST" &&
	before=$(objget_counter) &&
	"$H" denied tcxt0 ingress && "$H" denied tcxt0 egress &&
	[ "$(objget_counter)" -gt "$before" ] &&
	[ "$("$H" chain tcxt0 ingress)" = "$(first_program "$FIRST")" ]
'

test_done

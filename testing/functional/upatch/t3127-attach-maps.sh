#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3127 -- a load writes the map entries the plan of its attach script
# names into the maps of the upatch before it attaches a program, and
# `upatch reconcile` writes those a later plan names: for a device that
# appears and for one whose value changed. An entry no plan names any
# more stays, and leaves only a map the plan owns. A plan with an entry
# its map does not take, for a map the upatch does not have or that
# owns a map a program writes fails a load before anything is pinned,
# and fails a pass that leaves the entries and the links as they were.
# `status` names a map that lacks entries of its plan, and one its plan
# owns that holds others. The script of testing/fixtures/attach-maps.lua
# writes the MTU of each veth end called mapt and a digit into dev_mtu
# and into dev_seen, which its plan owns, under its index. It reads
# mapt from the .rodata of the upatch, so every entry a case finds shows
# that the load, the pass or `status` handed the script that variable.
# A upatch whose programs go on no device gets the entries of its plan
# from a pass as well: testing/fixtures/attach-maps-plain.lua does the
# same for the ends called mapq and a digit.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
B=/run/shirudo/bpffs/upatches
NAME=shirudo-test-attach-maps
PLAIN=shirudo-test-attach-maps-plain
command -v ip >/dev/null 2>&1 || test_skip_all "ip unavailable"
[ -s "$FIXTURES/$NAME.upatch" ] || test_skip_all "attach maps fixture unavailable"
[ -s "$FIXTURES/$PLAIN.upatch" ] ||
	test_skip_all "attach maps fixture without a device program unavailable"

WORK=$(mktemp -d)

load() {
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$NAME.upatch" "$@"
}

unload() {
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$NAME.unload.upatch"
}

reconcile() {
	"$SHIRUDO_BIN" upatch reconcile "$@"
}

# veth <end> <peer> <mtu>
veth() {
	ip link add "$1" mtu "$3" type veth peer name "$2"
}

# named <name>, for the names the script has a rule for: a veth pair,
# since the test kernel builds no dummy device.
named() {
	ip link add "$1" type veth peer name "$1p"
}

ifindex() {
	ip -o link show dev "$1" | cut -d: -f1
}

# The entries of a map, a line of index and MTU for each, by index.
# entries_of <upatch> <map>
entries_of() {
	"$SHIRUDO_BIN" upatch map "$1" "$2" --show-full | awk '
		$1 == "Key:" { key = $2 }
		$1 == "Value:" { print key, $2 }' | sort -n
}

# entries [<upatch>]
entries() {
	entries_of "${1:-$NAME}" dev_mtu
}

owned_entries() {
	entries_of "$NAME" dev_seen
}

cleanup() {
	unload >/dev/null 2>&1 || true
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$PLAIN.unload.upatch" >/dev/null 2>&1 || true
	for dev in mapt0 mapt1 mapq0 mapshort mapabsent mapown; do
		ip link del "$dev" >/dev/null 2>&1 || true
	done
}
trap 'cleanup; rm -rf "$WORK"' EXIT

test_maps_success() {
	cleanup
	test_expect_success "$@"
	cleanup
}

test_maps_success 'a load writes the entries of its plan and attaches its links' '
	veth mapt0 mapp0 1400 &&
	load &&
	[ -e "$B/$NAME/maps/dev_mtu" ] && [ -e "$B/$NAME/link_0" ] &&
	[ "$(entries)" = "$(ifindex mapt0) 1400" ] &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *OK" &&
	"$SHIRUDO_BIN" status --check
'

test_maps_success 'a pass writes the entry of a device that appears and of one that changed' '
	veth mapt0 mapp0 1400 &&
	load &&
	veth mapt1 mapp1 1300 &&
	ip link set dev mapt0 mtu 1280 &&
	"$SHIRUDO_BIN" status |
		grep -q "PlansApplied *WARN .*$NAME (the map dev_mtu lacks 2 of the 2 entries of its plan)" &&
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	reconcile &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$before" ] &&
	[ "$(entries)" = "$(printf "%s 1280\n%s 1300" "$(ifindex mapt0)" "$(ifindex mapt1)")" ] &&
	[ -e "$B/$NAME/link_1" ] &&
	! "$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN"
'

test_maps_success 'a pass that finds the entries of its plan writes nothing' '
	veth mapt0 mapp0 1400 &&
	load &&
	reconcile && reconcile &&
	[ "$(entries)" = "$(ifindex mapt0) 1400" ] &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *OK"
'

test_maps_success 'an entry no plan names any more stays in its map' '
	veth mapt0 mapp0 1400 && veth mapt1 mapp1 1300 &&
	load &&
	gone=$(ifindex mapt1) &&
	ip link del mapt1 &&
	reconcile &&
	[ "$(entries)" = "$(printf "%s 1400\n%s 1300" "$(ifindex mapt0)" "$gone")" ] &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *OK"
'

test_maps_success 'a pass takes the entry of a device that is gone out of a map its plan owns' '
	veth mapt0 mapp0 1400 && veth mapt1 mapp1 1300 &&
	load &&
	both=$(printf "%s 1400\n%s 1300" "$(ifindex mapt0)" "$(ifindex mapt1)") &&
	[ "$(owned_entries)" = "$both" ] &&
	ip link del mapt1 &&
	"$SHIRUDO_BIN" status |
		grep -q "PlansApplied *WARN .*$NAME (the map dev_seen holds 1 entry that its plan does not name)" &&
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	reconcile &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$before" ] &&
	[ "$(owned_entries)" = "$(ifindex mapt0) 1400" ] &&
	[ "$(entries)" = "$both" ] &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *OK"
'

test_maps_success 'a map its plan owns is empty once the plan has no entry for it' '
	veth mapt0 mapp0 1400 &&
	load &&
	[ "$(owned_entries)" = "$(ifindex mapt0) 1400" ] &&
	ip link del mapt0 &&
	reconcile &&
	[ -z "$(owned_entries)" ] &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *OK"
'

for bad in mapshort mapabsent mapown; do
	test_maps_success "a plan its maps do not take fails the load before a pin ($bad)" '
		veth mapt0 mapp0 1400 &&
		named '"$bad"' &&
		before=$(wc -l </var/lib/shirudo/eventlog) &&
		! load --report="$WORK/load.json" 2>"$WORK/load.err" &&
		[ "$(report_field phase <"$WORK/load.json")" = attach_plan ] &&
		[ "$(report_field category <"$WORK/load.json")" = attach_script_failed ] &&
		grep -q "attach plan: " "$WORK/load.err" &&
		[ ! -e "$B/$NAME" ] &&
		[ "$(wc -l </var/lib/shirudo/eventlog)" = "$before" ] &&
		ip link del '"$bad"' &&
		load &&
		[ "$(entries)" = "$(ifindex mapt0) 1400" ]
	'
done

test_maps_success 'a plan its maps do not take fails the pass and changes nothing' '
	veth mapt0 mapp0 1400 &&
	load &&
	veth mapt1 mapp1 1300 &&
	named mapshort &&
	category=$(reconcile --report=- 2>/dev/null | report_field category) &&
	[ "$category" = attach_script_failed ] &&
	[ "$(entries)" = "$(ifindex mapt0) 1400" ] &&
	[ ! -e "$B/$NAME/link_1" ] &&
	"$SHIRUDO_BIN" status |
		grep -q "PlansApplied *WARN .*$NAME (the map dev_mtu does not take the entries of its plan)" &&
	ip link del mapshort &&
	reconcile &&
	[ "$(entries)" = "$(printf "%s 1400\n%s 1300" "$(ifindex mapt0)" "$(ifindex mapt1)")" ] &&
	[ -e "$B/$NAME/link_1" ] &&
	! "$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN"
'

test_maps_success 'a plan for a map the upatch has not pinned fails the pass' '
	veth mapt0 mapp0 1400 &&
	load &&
	named mapabsent &&
	category=$(reconcile --report=- 2>/dev/null | report_field category) &&
	[ "$category" = attach_script_failed ] &&
	"$SHIRUDO_BIN" status |
		grep -q "PlansApplied *WARN .*$NAME (its plan names a map it has not pinned)" &&
	ip link del mapabsent &&
	reconcile &&
	! "$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN"
'

test_maps_success 'a pass writes the entries of a upatch without a device program' '
	veth mapq0 mapr0 1400 &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$PLAIN.upatch" &&
	[ "$(entries "$PLAIN")" = "$(ifindex mapq0) 1400" ] &&
	ip link set dev mapq0 mtu 1280 &&
	"$SHIRUDO_BIN" status |
		grep -q "PlansApplied *WARN .*$PLAIN (the map dev_mtu lacks 1 of the 1 entries of its plan)" &&
	reconcile &&
	[ "$(entries "$PLAIN")" = "$(ifindex mapq0) 1280" ] &&
	! "$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN"
'

test_done

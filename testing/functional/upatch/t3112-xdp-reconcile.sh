#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3112 -- `upatch reconcile` runs the attach script of each loaded upatch
# with an XDP program again and makes the device links those of its plan:
# it attaches what is missing, removes the links of devices that are gone
# or that the plan no longer names, keeps the link of a device that left
# the namespace, and records a link that a device refuses once a boot. A
# device that takes the index of a planned one while the pass waits for
# the register lock gets the link by that index, and loses it to the
# second run of the script, which does not name it.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
H=./helper/test-xdp
B=/run/shirudo/bpffs/upatches
NAME=shirudo-test-xdp-virtual
CONFLICT=shirudo-test-xdp-conflict
[ -x "$H" ] || test_skip_all "XDP helper unavailable"
command -v ip >/dev/null 2>&1 || test_skip_all "ip unavailable"
command -v python3 >/dev/null 2>&1 || test_skip_all "python3 unavailable"
for name in "$NAME" "$CONFLICT"; do
	[ -s "$FIXTURES/$name.upatch" ] || test_skip_all "XDP fixture unavailable"
done

load() {
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$1.upatch"
}

unload() {
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$1.unload.upatch"
}

reconcile() {
	"$SHIRUDO_BIN" upatch reconcile
}

# The link_refused records of upatch $1 with the category $2: one a boot,
# whichever load or pass met the refusal first.
refusals() {
	grep "\"type\":\"link_refused\"" /var/lib/shirudo/eventlog |
		grep "\"name\":\"$1\"" | grep -c "\"category\":\"$2\""
}

add_pair() {
	ip link add "$1" index "$2" type veth peer name "$3" index "$4" &&
		ip link set "$1" up && ip link set "$3" up
}

# swapped_pass <device> <index> <new> <peer> <peer index>: a pass that
# has run its scripts and waits for the register lock, held here while
# <device> is deleted and the veth <new> made at its index, with the alias
# that keeps it out of the plan. The exit status is the pass's.
swapped_pass() {
	python3 - "$SHIRUDO_BIN" "$@" <<'PY'
import fcntl
import os
import subprocess
import sys
import time

shirudo, device, index, new, peer, peer_index = sys.argv[1:7]
lock = os.open("/run/shirudo/bpffs", os.O_RDONLY | os.O_DIRECTORY)
st = os.fstat(lock)
inode = "%02x:%02x:%d" % (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
fcntl.flock(lock, fcntl.LOCK_EX)
run = subprocess.Popen([shirudo, "upatch", "reconcile"])
deadline = time.monotonic() + 60


def waits():
    with open("/proc/locks", encoding="ascii") as locks:
        return any("->" in line and inode in line for line in locks)


while not waits():
    if run.poll() is not None or time.monotonic() > deadline:
        sys.exit("the pass did not wait for the register lock")
    time.sleep(0.05)
for command in (
    ["ip", "link", "del", device],
    ["ip", "link", "add", new, "index", index, "type", "veth",
     "peer", "name", peer, "index", peer_index],
    ["ip", "link", "set", new, "alias", "left-out"],
    ["ip", "link", "set", new, "up"],
    ["ip", "link", "set", peer, "up"],
):
    subprocess.run(command, check=True)
os.close(lock)
sys.exit(run.wait())
PY
}

cleanup() {
	for name in "$NAME" "$CONFLICT"; do
		unload "$name" >/dev/null 2>&1 || true
	done
	for dev in xdpa xdpb xdpc xdpd xdpe xdpf xdpfail; do
		ip link del "$dev" >/dev/null 2>&1 || true
	done
	ip netns del xdp-test-a >/dev/null 2>&1 || true
}
trap cleanup EXIT

test_xdp_success() {
	cleanup
	test_expect_success "$@"
}

test_xdp_success 'a pass with no XDP upatch does nothing' '
	reconcile
'

test_xdp_success 'a upatch with no device yet attaches when one appears' '
	load "$NAME" &&
	[ -e "$B/$NAME/xdp_prog_0" ] && [ ! -e "$B/$NAME/link_0" ] &&
	"$SHIRUDO_BIN" upatch list | grep -q "$NAME" &&
	"$SHIRUDO_BIN" upatch get "$NAME" >/dev/null &&
	add_pair xdpa 30000 xdpb 30001 &&
	reconcile &&
	[ -e "$B/$NAME/link_0" ] &&
	[ "$("$H" query xdpa)" -gt 0 ]
'

test_xdp_success 'a device added after load is attached, once' '
	add_pair xdpa 30000 xdpb 30001 &&
	load "$NAME" &&
	add_pair xdpc 30010 xdpd 30011 &&
	[ "$("$H" query xdpc)" = 0 ] &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN .*$NAME on xdpc (not attached)" &&
	[ "$(device_links "$NAME")" = "xdp_virtual xdpa attached None None
xdp_virtual xdpc pending None not attached" ] &&
	reconcile &&
	[ "$("$H" query xdpc)" -gt 0 ] &&
	[ "$("$H" query xdpd)" = 0 ] &&
	! "$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN" &&
	[ "$(device_links "$NAME")" = "xdp_virtual xdpa attached None None
xdp_virtual xdpc attached None None" ] &&
	[ -e "$B/$NAME/link_1" ] && [ ! -e "$B/$NAME/link_2" ] &&
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	pins=$(ls "$B/$NAME" | wc -l) &&
	reconcile &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$before" ] &&
	[ "$(ls "$B/$NAME" | wc -l)" = "$pins" ]
'

test_xdp_success 'a device another program occupies is left alone' '
	add_pair xdpa 30000 xdpb 30001 &&
	load "$NAME" &&
	ip link del xdpa &&
	add_pair xdpc 30010 xdpd 30011 &&
	load "$CONFLICT" &&
	id=$("$H" query xdpc) && [ "$id" -gt 0 ] &&
	out=$(reconcile 2>&1) &&
	[ "$("$H" query xdpc)" = "$id" ] &&
	! printf "%s\n" "$out" | grep -q "attach to xdpc" &&
	! ls "$B/$NAME" | grep -q "^link_" &&
	[ "$(refusals "$NAME" xdp_device_occupied)" = 1 ] &&
	"$SHIRUDO_BIN" status |
		grep -q "PlansApplied *WARN .*$NAME on xdpc (another XDP program attached)" &&
	[ "$(device_links "$NAME")" = "xdp_virtual xdpc refused None another XDP program attached" ] &&
	unload "$CONFLICT" &&
	reconcile &&
	[ -e "$B/$NAME/link_0" ] &&
	[ "$("$H" query xdpc)" -gt 0 ] &&
	! "$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN"
'

test_xdp_success 'a gone device loses its pin and no live index is reused' '
	add_pair xdpa 30000 xdpb 30001 &&
	add_pair xdpc 30010 xdpd 30011 &&
	load "$NAME" &&
	[ -e "$B/$NAME/link_0" ] && [ -e "$B/$NAME/link_1" ] &&
	ip link del xdpa &&
	"$SHIRUDO_BIN" status --check &&
	"$SHIRUDO_BIN" init &&
	add_pair xdpe 30020 xdpf 30021 &&
	reconcile &&
	[ ! -e "$B/$NAME/link_0" ] &&
	[ -e "$B/$NAME/link_1" ] && [ -e "$B/$NAME/link_2" ] &&
	[ "$("$H" query xdpc)" -gt 0 ] &&
	[ "$("$H" query xdpe)" -gt 0 ]
'

test_xdp_success 'a pass after unload leaves nothing behind' '
	add_pair xdpa 30000 xdpb 30001 &&
	load "$NAME" &&
	unload "$NAME" &&
	reconcile &&
	[ ! -e "$B/$NAME" ] &&
	[ "$("$H" query xdpa)" = 0 ]
'

# The link of xdpa still names index 30000 after the move. The plan then
# names xdpb alone, and no device here has that index. Removing one end of
# the pair removes both.
test_xdp_success 'a veth end moved away keeps its link until it is gone' '
	add_pair xdpa 30000 xdpb 30001 &&
	load "$NAME" &&
	[ "$("$H" query xdpa)" -gt 0 ] && [ "$("$H" query xdpb)" = 0 ] &&
	ip netns add xdp-test-a &&
	ip link set xdpa netns xdp-test-a &&
	reconcile &&
	[ "$(ip netns exec xdp-test-a "$H" query xdpa)" -gt 0 ] &&
	[ "$("$H" query xdpb)" -gt 0 ] &&
	[ -e "$B/$NAME/link_0" ] && [ -e "$B/$NAME/link_1" ] &&
	out=$("$SHIRUDO_BIN" status) &&
	printf "%s\n" "$out" |
		grep -q "PlansApplied *OK .*$NAME on ifindex 30000 (kept: its device left the namespace)" &&
	printf "%s\n" "$out" | grep -q "xdp/xdpb (1 away)" &&
	ip netns exec xdp-test-a ip link del xdpa &&
	reconcile &&
	[ ! -e "$B/$NAME/link_0" ] && [ ! -e "$B/$NAME/link_1" ] &&
	! "$SHIRUDO_BIN" status | grep -q "PlansApplied .*kept"
'

# A device made with the index of one that left would pass for the device
# the old link is on. Only xdpc itself says that it runs no program. The
# link a pass gives it reads as on the same device as the old one, and
# nothing says which of the two devices is away: the pass takes its link
# off again, and xdpc gets one once the old link is gone.
test_xdp_success 'a device with the index of one that moved away waits for that link to go' '
	add_pair xdpa 30000 xdpb 30001 &&
	load "$NAME" &&
	ip netns add xdp-test-a &&
	ip link set xdpa netns xdp-test-a &&
	add_pair xdpc 30000 xdpd 30011 &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN .*$NAME on xdpc (not attached)" &&
	out=$(reconcile 2>&1) &&
	printf "%s\n" "$out" |
		grep -q "detached link_1 again: a second link reads as on ifindex 30000" &&
	[ "$("$H" query xdpc)" = 0 ] && [ "$("$H" query xdpb)" -gt 0 ] &&
	[ "$(ip netns exec xdp-test-a "$H" query xdpa)" -gt 0 ] &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN .*$NAME on xdpc (not attached)" &&
	ip netns exec xdp-test-a ip link del xdpa &&
	reconcile &&
	[ "$("$H" query xdpc)" -gt 0 ] &&
	! "$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN"
'

# The fixture's script leaves a device with this alias out of its plan.
test_xdp_success 'a device the plan stops naming loses the program' '
	add_pair xdpa 30000 xdpb 30001 &&
	load "$NAME" &&
	[ "$("$H" query xdpa)" -gt 0 ] &&
	ip link set xdpa alias left-out &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN .*$NAME on xdpa (not in the plan)" &&
	[ "$(device_links "$NAME")" = "xdp_virtual xdpa unplanned None not in the plan" ] &&
	reconcile &&
	[ "$("$H" query xdpa)" = 0 ] &&
	[ ! -e "$B/$NAME/link_0" ] && [ -e "$B/$NAME/xdp_prog_0" ] &&
	! "$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN"
'

# The fixture's script fails while a device has this name.
test_xdp_success 'a device that takes the index of a planned one during a pass keeps no link' '
	add_pair xdpa 30000 xdpb 30001 &&
	load "$NAME" &&
	[ -e "$B/$NAME/link_0" ] &&
	add_pair xdpc 30010 xdpd 30011 &&
	swapped_pass xdpc 30010 xdpe xdpf 30011 &&
	[ "$("$H" query xdpe)" = 0 ] &&
	[ ! -e "$B/$NAME/link_1" ] &&
	[ "$("$H" query xdpa)" -gt 0 ]
'

test_xdp_success 'a script that fails keeps the links, fails the pass and shows in status' '
	add_pair xdpa 30000 xdpb 30001 &&
	load "$NAME" &&
	ip link add xdpfail type bridge &&
	add_pair xdpc 30010 xdpd 30011 &&
	category=$("$SHIRUDO_BIN" upatch reconcile --report=- 2>/dev/null |
		report_field category) &&
	[ "$category" = attach_script_failed ] &&
	[ "$("$H" query xdpa)" -gt 0 ] && [ "$("$H" query xdpc)" = 0 ] &&
	"$SHIRUDO_BIN" status |
		grep -q "PlansApplied *WARN .*$NAME (the attach script failed)" &&
	[ "$(device_links "$NAME")" = "unavailable its attach script failed" ] &&
	"$SHIRUDO_BIN" upatch get "$NAME" |
		grep -q "^  unavailable: its attach script failed$" &&
	ip link del xdpfail &&
	reconcile &&
	[ "$("$H" query xdpc)" -gt 0 ] &&
	! "$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN"
'

test_xdp_success 'a driver refusing one device warns, spares the others and shows in status' '
	add_pair xdpa 30000 xdpb 30001 &&
	load "$NAME" &&
	ip link add xdpc index 30010 numrxqueues 1 type veth \
		peer name xdpd index 30011 numtxqueues 2 &&
	ip link set xdpc up && ip link set xdpd up &&
	add_pair xdpe 30020 xdpf 30021 &&
	out=$(reconcile 2>&1) &&
	[ "$("$H" query xdpc)" = 0 ] &&
	[ "$("$H" query xdpe)" -gt 0 ] &&
	printf "%s\n" "$out" | grep -q "attach to xdpc" &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN .*$NAME on xdpc (no native XDP)" &&
	[ "$(refusals "$NAME" xdp_driver_refused)" = 1 ]
'

# No load in this family's boot has the conflict fixture meet a bridge, so
# the record is this pass's to write.
test_xdp_success 'a pass records a refused link once and reports the register it left' '
	load "$CONFLICT" &&
	ip link add xdpe type bridge && ip link set xdpe up &&
	[ "$(refusals "$CONFLICT" xdp_native_unsupported)" = 0 ] &&
	tpm=$("$SHIRUDO_BIN" upatch reconcile --report=- 2>/dev/null |
		report_field tpm) &&
	case $tpm in *chain_after*) true ;; *) false ;; esac &&
	[ "$(refusals "$CONFLICT" xdp_native_unsupported)" = 1 ] &&
	"$SHIRUDO_BIN" status --include-eventlog |
		grep -q "link_refused  *$CONFLICT " &&
	"$SHIRUDO_BIN" status --json --include-eventlog |
		grep -q "\"link\":{\"program\":\"xdp_virtual\",\"ifindex\":[0-9]*,\"device\":\"xdpe\",\"category\":\"xdp_native_unsupported\"}" &&
	"$SHIRUDO_BIN" status --check &&
	lines=$(wc -l </var/lib/shirudo/eventlog) &&
	tpm=$("$SHIRUDO_BIN" upatch reconcile --report=- 2>/dev/null |
		report_field tpm) &&
	[ "$tpm" = None ] &&
	[ "$(wc -l </var/lib/shirudo/eventlog)" = "$lines" ]
'

test_xdp_success 'an unload racing a pass is not tampering' '
	add_pair xdpa 30000 xdpb 30001 &&
	(
		i=0
		while [ "$i" -lt 30 ]; do
			load "$NAME" >/dev/null 2>&1
			unload "$NAME" >/dev/null 2>&1
			i=$((i + 1))
		done
	) &
	churn=$!
	bad=0
	while kill -0 "$churn" 2>/dev/null; do
		report=$("$SHIRUDO_BIN" upatch reconcile --report=- 2>/dev/null) || bad=1
		case $report in *tampered*) bad=1 ;; esac
	done
	wait "$churn"
	[ "$bad" = 0 ]
'

test_done

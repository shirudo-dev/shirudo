#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3125 -- shirudo-xdp-reconcile.socket starts a pass of `upatch
# reconcile` when a device or an address changes. With the timer off and
# no pass run by hand, a veth end made after a load gets its links and one
# that goes loses its pins, an address added to a device starts a pass,
# and a burst of devices made and removed leaves the socket unit
# listening, no unit failed and the last device linked. So does a burst
# that overflows the socket's queue while a pass waits. The
# upatch is the first of t3132, whose script names the veth ends called
# tcxt and a digit and plans two links for each.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
B=/run/shirudo/bpffs/upatches
NAME=shirudo-test-tcx-a
SOCKET=shirudo-xdp-reconcile.socket
SERVICE=shirudo-xdp-reconcile.service
TIMER=shirudo-xdp-reconcile.timer
command -v ip >/dev/null 2>&1 || test_skip_all "ip unavailable"
command -v systemctl >/dev/null 2>&1 || test_skip_all "systemctl unavailable"
[ -s "$FIXTURES/$NAME.upatch" ] || test_skip_all "tcx fixture unavailable"
WORK=$(mktemp -d)
mkfifo "$WORK/fifo" || test_skip_all "cannot make a fifo"

state() {
	systemctl show -p ActiveState --value "$1"
}

result() {
	systemctl show -p Result --value "$1"
}

links() {
	find "$B/$NAME" -maxdepth 1 -name 'link_*' 2>/dev/null | wc -l
}

# A pass holds the config operation lock, and a oneshot service is
# activating for as long as it runs.
wait_pass() {
	tries=0
	while [ "$(state "$SERVICE")" = activating ]; do
		tries=$((tries + 1))
		[ "$tries" -le 300 ] || return 1
		sleep 0.1
	done
}

# When the last pass ended, which no two passes share.
last_pass() {
	systemctl show -p ExecMainExitTimestampMonotonic --value "$SERVICE"
}

# Up to 30 seconds for a pass that ended after the one of $1.
wait_pass_after() {
	tries=0
	while [ "$(state "$SERVICE")" = activating ] || [ "$(last_pass)" = "$1" ]; do
		tries=$((tries + 1))
		[ "$tries" -le 300 ] || return 1
		sleep 0.1
	done
}

# Up to 30 seconds for the upatch to have $1 link pins.
wait_links() {
	tries=0
	while [ "$(links)" != "$1" ]; do
		tries=$((tries + 1))
		[ "$tries" -le 300 ] || return 1
		sleep 0.1
	done
}

veth() {
	ip link add "$1" type veth peer name "$2"
}

# Makes and removes $1 veth pairs the attach script does not name.
burst() {
	made=0
	while [ "$made" -lt "$1" ]; do
		veth "evb$made" "evp$made" && ip link del "evb$made" || return 1
		made=$((made + 1))
	done
}

# Makes $1 veth pairs the attach script does not name in one run of ip,
# then removes them.
flood() {
	seq 0 $(($1 - 1)) | sed 's/.*/link add evb& type veth peer name evp&/' | ip -batch - &&
	seq 0 $(($1 - 1)) | sed 's/.*/link del evb&/' | ip -batch -
}

# The reports the kernel dropped at the socket systemd holds for the
# unit. systemd-resolved has a socket in the same groups.
dropped() {
	groups=$(systemctl show -p Listen --value "$SOCKET" | cut -d' ' -f2) &&
	held=$(readlink /proc/1/fd/* 2>/dev/null |
		sed -n 's/^socket:\[\(.*\)\]$/\1/p' | tr '\n' ' ') &&
	awk -v groups="$(printf '%08x' "$groups")" -v held=" $held" \
		'$4 == groups && index(held, " " $10 " ") { n += $9 } END { print n + 0 }' \
		/proc/net/netlink
}

# Starts a command that sleeps in the open of a FIFO with the config
# operation lock held. A pass reads the socket before it waits for that
# lock, so nothing reads the reports that arrive until the release.
hold_lock() {
	"$SHIRUDO_BIN" bpm info "$WORK/fifo" >/dev/null 2>&1 &
	echo $! >"$WORK/holder"
	tries=0
	until grep -q "FLOCK .* WRITE $(cat "$WORK/holder") " /proc/locks; do
		tries=$((tries + 1))
		[ "$tries" -le 100 ] || return 1
		sleep 0.1
	done
}

release_lock() {
	fifo_release "$WORK/fifo" && rm -f "$WORK/holder"
}

cleanup() {
	if [ -s "$WORK/holder" ]; then
		kill "$(cat "$WORK/holder")" >/dev/null 2>&1 || true
		rm -f "$WORK/holder"
	fi
	systemctl stop "$SOCKET" >/dev/null 2>&1 || true
	wait_pass || true
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$NAME.unload.upatch" >/dev/null 2>&1 || true
	for dev in /sys/class/net/tcxt[01] /sys/class/net/evb*; do
		[ ! -e "$dev" ] || ip link del "${dev##*/}" >/dev/null 2>&1 || true
	done
}
trap 'cleanup; rm -rf "$WORK"' EXIT

# The socket unit asks for a pass when it starts, which is over before the
# load, and the load finds no device to attach to.
listening_and_loaded() {
	systemctl start "$SOCKET" && wait_pass &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$NAME.upatch" &&
	[ "$(links)" = 0 ]
}

test_events_success() {
	cleanup
	test_expect_success "$1" "listening_and_loaded && $2"
	cleanup
}

test_events_success 'the socket unit listens in the groups of device and address changes, without the timer' '
	[ "$(state "$SOCKET")" = active ] &&
	systemctl show -p Listen "$SOCKET" | grep -q "^Listen=route 273 (Netlink)$" &&
	[ "$(state "$TIMER")" != active ]
'

test_events_success 'a device made after a load gets its links, and one that goes loses its pins' '
	veth tcxt0 tcxp0 &&
	wait_links 2 && wait_pass &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *OK" &&
	ip link del tcxt0 &&
	wait_links 0 && wait_pass &&
	[ "$(result "$SERVICE")" = success ]
'

test_events_success 'an address added to a device starts a pass' '
	veth tcxt0 tcxp0 &&
	wait_links 2 && wait_pass &&
	before=$(last_pass) &&
	ip addr add 192.0.2.1/32 dev tcxt0 &&
	wait_pass_after "$before" &&
	[ "$(result "$SERVICE")" = success ]
'

test_events_success 'a burst of device changes leaves the socket unit listening and the last device linked' '
	burst 100 &&
	veth tcxt1 tcxp1 &&
	wait_links 2 && wait_pass &&
	[ "$(state "$SOCKET")" = active ] &&
	[ "$(result "$SOCKET")" = success ] &&
	[ "$(result "$SERVICE")" = success ] &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *OK"
'

test_events_success 'an overflow of the socket leaves the socket unit listening and the next device linked' '
	hold_lock &&
	before=$(dropped) &&
	flood 300 &&
	[ "$(dropped)" -gt "$before" ] &&
	release_lock && wait_pass &&
	veth tcxt1 tcxp1 &&
	wait_links 2 && wait_pass &&
	[ "$(state "$SOCKET")" = active ] &&
	[ "$(result "$SOCKET")" = success ] &&
	[ "$(result "$SERVICE")" = success ] &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *OK"
'

test_done

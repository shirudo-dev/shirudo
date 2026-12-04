#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3121 -- the CVE-2026-63984 RPL detector of upatches/kernel-cve, built
# from its shipped source and driven by the shipped probe over a veth
# pair. The fentry program counts every ipv6_rpl_srh_decompress() call in
# activity and the calls with n + 1 > 127 in hits. A header sent while
# the receiver's rpl_seg_enabled is off moves nothing; an ordinary header
# and one with n = 126, the most the fix lets through, move activity
# only; a header with n = 127 moves both counters on a kernel without the
# fix and neither on one with it, which drops the header in
# ipv6_rpl_srh_rcv() before the call.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v ip >/dev/null 2>&1 || test_skip_all "no ip"
FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=cve-2026-63984-rpl-detector
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
PROBE="$FIXTURES/cve-2026-63984-rpl-probe.py"
PIN=/run/shirudo/bpffs/upatches/$NAME/link
TX=shrpl0
RX=shrpl1
SRC=fd00:5e::1
DST=fd00:5e::2
ALL=/proc/sys/net/ipv6/conf/all/rpl_seg_enabled
ALL_BEFORE=

cleanup() {
	if [ -e "$PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck \
			>/dev/null 2>&1 || true
	fi
	ip link del "$TX" >/dev/null 2>&1 || true
	[ -z "$ALL_BEFORE" ] || echo "$ALL_BEFORE" >"$ALL"
}
trap cleanup EXIT

[ -s "$LOAD" ] || test_skip_all "missing rpl-detector fixture"
[ -s "$UNLOAD" ] || test_skip_all "missing rpl-detector unload fixture"
[ -s "$PROBE" ] || test_skip_all "missing CVE-2026-63984 probe"
[ -e "$ALL" ] || test_skip_all "kernel has no rpl_seg_enabled"

# The sender has no IPv6 of its own, so that it sends nothing but the
# probe's frames and every packet the receiver counts is one of them.
ip link add "$TX" type veth peer name "$RX" >/dev/null 2>&1 ||
	test_skip_all "no veth pair"
echo 1 >"/proc/sys/net/ipv6/conf/$TX/disable_ipv6"
ip -6 addr add "$DST/64" dev "$RX" nodad
ip link set "$TX" up
ip link set "$RX" up
ALL_BEFORE=$(cat "$ALL")
echo 1 >"$ALL"

# Packets that reached the IPv6 receive path of the receiver.
received() {
	awk '$1 == "Ip6InReceives" { print $2 }' "/proc/net/dev_snmp6/$RX"
}

# The per-cpu counters are summed across CPUs under "sum" in the map JSON.
read_count() {
	"$SHIRUDO_BIN" upatch get "$NAME" --json |
		python3 -c 'import json, sys
doc = json.load(sys.stdin)
m = next(x for x in doc["upatch"]["maps"] if x["name"] == sys.argv[1])
print(int(m["entries"][0]["sum"], 0))' "$1"
}

# Send one header with the given n, wait for the receiver to take it in,
# and print how far received, activity and hits moved.
send() {
	r0=$(received) && a0=$(read_count activity) && h0=$(read_count hits) &&
	[ "$(python3 "$PROBE" "$TX" "$RX" "$SRC" "$DST" "$1")" = SENT ] &&
	i=0 &&
	while [ "$(received)" = "$r0" ] && [ "$i" -lt 50 ]; do
		sleep 0.1
		i=$((i + 1))
	done &&
	sleep 0.2 &&
	echo "$(($(received) - r0)) $(($(read_count activity) - a0))" \
		"$(($(read_count hits) - h0))"
}

test_expect_success 'the detector loads at fentry/ipv6_rpl_srh_decompress' '
	"$SHIRUDO_BIN" upatch load "$LOAD" --no-precheck >/dev/null 2>&1 &&
	[ -e "$PIN" ] &&
	"$SHIRUDO_BIN" upatch get "$NAME" --json |
		python3 -c "import json, sys
p = json.load(sys.stdin)[\"upatch\"][\"programs\"]
assert [x[\"location\"] for x in p] == \
    [\"fentry/ipv6_rpl_srh_decompress\"], p"
'

test_expect_success 'a header the receiver does not accept moves nothing' '
	echo 0 >"/proc/sys/net/ipv6/conf/$RX/rpl_seg_enabled" &&
	[ "$(send 1)" = "1 0 0" ]
'

test_expect_success 'an ordinary header moves activity only' '
	echo 1 >"/proc/sys/net/ipv6/conf/$RX/rpl_seg_enabled" &&
	[ "$(send 1)" = "1 1 0" ]
'

test_expect_success 'a header with n = 126, the most the fix lets through, moves activity only' '
	echo 1 >"/proc/sys/net/ipv6/conf/$RX/rpl_seg_enabled" &&
	[ "$(send 126)" = "1 1 0" ]
'

test_expect_success 'a header with n = 127 moves hits with activity or neither' '
	echo 1 >"/proc/sys/net/ipv6/conf/$RX/rpl_seg_enabled" &&
	moved=$(send 127) &&
	echo "received, activity, hits: $moved" >&2 &&
	{ [ "$moved" = "1 1 1" ] || [ "$moved" = "1 0 0" ]; }
'

test_expect_success 'the detector unloads' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck >/dev/null 2>&1 &&
	[ ! -e "$PIN" ]
'

test_done

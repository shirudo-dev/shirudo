#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3128 -- `upatch plan` runs the attach script of a loaded upatch and
# prints the plan it returns for the devices the node has, as text and
# as JSON, and changes no link, no map entry and no record. `--record`
# writes the dumps of the run as an attach recording, for a script that
# fails as well, and never into sealed state. A upatch without a script
# and one that is not loaded have no plan. The script of
# testing/fixtures/attach-maps.lua selects the veth ends called mapt and
# a digit and writes the MTU of each into dev_mtu and into dev_seen,
# which its plan owns; the one of testing/fixtures/xdp-virtual.lua fails
# while a device is named xdpfail.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
B=/run/shirudo/bpffs/upatches
EVENTLOG=/var/lib/shirudo/eventlog
NAME=shirudo-test-attach-maps
FAILING=shirudo-test-xdp-virtual
PLAIN=shirudo-test-basic
command -v ip >/dev/null 2>&1 || test_skip_all "ip unavailable"
command -v python3 >/dev/null 2>&1 || test_skip_all "python3 unavailable"
for name in "$NAME" "$FAILING" "$PLAIN"; do
	[ -s "$FIXTURES/$name.upatch" ] || test_skip_all "fixture $name unavailable"
done

WORK=$(mktemp -d)
PLAIN_LOADED=
[ -d "$B/$PLAIN" ] || PLAIN_LOADED=here

load() {
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$1.upatch"
}

unload() {
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$1.unload.upatch"
}

plan() {
	"$SHIRUDO_BIN" upatch plan "$@"
}

# veth <end> <peer> <mtu>
veth() {
	ip link add "$1" mtu "$3" type veth peer name "$2"
}

ifindex() {
	ip -o link show dev "$1" | cut -d: -f1
}

# The four bytes of a device index or an MTU as a map holds them, in hex.
le32() {
	printf '%02x%02x%02x%02x' $(($1 & 255)) $(($1 >> 8 & 255)) \
		$(($1 >> 16 & 255)) $(($1 >> 24 & 255))
}

# The entries of dev_mtu, a line of index and MTU for each, by index.
entries() {
	"$SHIRUDO_BIN" upatch map "$NAME" dev_mtu --show-full | awk '
		$1 == "Key:" { key = $2 }
		$1 == "Value:" { print key, $2 }' | sort -n
}

# recording_dumps <file>: the netlink protocol and message type of each
# dump the recording holds, a line for each, read as the format page
# lays a recording out; fails on a file that is laid out otherwise.
recording_dumps() {
	python3 -c '
import struct, sys
data = open(sys.argv[1], "rb").read()
magic, version, records = struct.unpack_from("<III", data, 0)
assert magic == 0x43525441 and version == 1, (magic, version)
at = 12
for _ in range(records):
    kind, length = struct.unpack_from("<II", data, at)
    at += 8
    end = at + length
    assert kind == 1 and end <= len(data), (kind, length)
    protocol, kind, request, answers = struct.unpack_from("<IIII", data, at)
    at += 16 + request
    for _ in range(answers):
        (size,) = struct.unpack_from("<I", data, at)
        at += 4 + size
    assert at == end, (at, end)
    print(protocol, kind, answers)
assert at == len(data), (at, len(data))
' "$1"
}

cleanup() {
	unload "$NAME" >/dev/null 2>&1 || true
	unload "$FAILING" >/dev/null 2>&1 || true
	for dev in mapt0 mapt1 xdpfail; do
		ip link del "$dev" >/dev/null 2>&1 || true
	done
}

finish() {
	cleanup
	[ -z "$PLAIN_LOADED" ] || unload "$PLAIN" >/dev/null 2>&1 || true
	rm -rf "$WORK" || true
}
trap finish EXIT

test_plan_success() {
	cleanup
	test_expect_success "$@"
	cleanup
}

test_plan_success 'plan prints the links, the map entries and the owned maps of the plan' '
	veth mapt0 mapp0 1400 && veth mapt1 mapp1 1300 &&
	load "$NAME" &&
	payload=$("$SHIRUDO_BIN" upatch info "$FIXTURES/$NAME.upatch" --json |
		python3 -c "import json, sys; print(json.load(sys.stdin)[\"payload_sha256\"])") &&
	one=$(ifindex mapt0) && two=$(ifindex mapt1) &&
	{
		printf "%-22s %s\n" "Name:" "$NAME" "Payload sha256:" "$payload" &&
		printf "\nDevice links (2):\n" &&
		printf "  %-24s  %-11s  %-10s  %s\n" PROGRAM SECTION IFINDEX "ON REFUSAL" \
			mtu_in tcx/ingress "$one" fail mtu_in tcx/ingress "$two" fail &&
		printf "\nMap entries (4):\n" &&
		printf "  %-24s  %-8s  %s\n" MAP KEY VALUE \
			dev_mtu "$(le32 "$one")" "$(le32 1400)" \
			dev_mtu "$(le32 "$two")" "$(le32 1300)" \
			dev_seen "$(le32 "$one")" "$(le32 1400)" \
			dev_seen "$(le32 "$two")" "$(le32 1300)" &&
		printf "\nOwned maps (1):\n  dev_seen\n" &&
		printf "\nPolicy labels (0):\n  none\n"
	} >"$WORK/text.want" &&
	plan "$NAME" >"$WORK/text.out" &&
	cmp "$WORK/text.out" "$WORK/text.want" >&2
'

test_plan_success 'plan --json gives the same plan with each key and value whole' '
	veth mapt0 mapp0 1400 &&
	load "$NAME" &&
	plan "$NAME" --json >"$WORK/json.out" &&
	python3 -c "
import json, sys
text = open(sys.argv[1]).read()
assert text.startswith(\"{\\\"schema\\\":1,\"), text[:40]
d = json.loads(text)
name, index, key, mtu = sys.argv[2:6]
assert d[\"name\"] == name and len(d[\"payload_sha256\"]) == 64, d
assert d[\"links\"] == [{\"program\": \"mtu_in\", \"section\": \"tcx/ingress\",
                        \"ifindex\": int(index), \"on_refusal\": \"fail\"}], d
assert d[\"map_entries\"] == [
    {\"map\": \"dev_mtu\", \"key\": key, \"value\": mtu},
    {\"map\": \"dev_seen\", \"key\": key, \"value\": mtu},
], d
assert d[\"owned_maps\"] == [\"dev_seen\"], d
assert d[\"policy_labels\"] == [], d
" "$WORK/json.out" "$NAME" "$(ifindex mapt0)" "$(le32 "$(ifindex mapt0)")" "$(le32 1400)"
'

test_plan_success 'plan changes no link, no map entry and no record' '
	veth mapt0 mapp0 1400 &&
	load "$NAME" &&
	veth mapt1 mapp1 1300 &&
	before=$(sha256sum "$EVENTLOG" | cut -d" " -f1) &&
	plan "$NAME" >"$WORK/later.out" &&
	grep -q "^Device links (2):\$" "$WORK/later.out" &&
	grep -q "^Map entries (4):\$" "$WORK/later.out" &&
	[ -e "$B/$NAME/link_0" ] && [ ! -e "$B/$NAME/link_1" ] &&
	[ "$(entries)" = "$(ifindex mapt0) 1400" ] &&
	[ "$(sha256sum "$EVENTLOG" | cut -d" " -f1)" = "$before" ] &&
	"$SHIRUDO_BIN" status | grep -q "PlansApplied *WARN .*$NAME"
'

test_plan_success 'plan --record writes the dumps of the run as an attach recording' '
	veth mapt0 mapp0 1400 &&
	load "$NAME" &&
	plan "$NAME" >"$WORK/plain.out" &&
	plan "$NAME" --record "$WORK/node.rec" >"$WORK/recorded.out" &&
	cmp "$WORK/plain.out" "$WORK/recorded.out" >&2 &&
	[ "$(stat -c %a "$WORK/node.rec")" = 600 ] &&
	recording_dumps "$WORK/node.rec" >"$WORK/node.dumps" &&
	grep -q "^0 18 [1-9]" "$WORK/node.dumps"
'

test_plan_success 'a script that fails gives no plan and leaves its dumps in the recording' '
	load "$FAILING" &&
	ip link add xdpfail type bridge &&
	! plan "$FAILING" --record "$WORK/failed.rec" >"$WORK/failed.out" 2>"$WORK/failed.err" &&
	! test -s "$WORK/failed.out" &&
	grep -q "upatch plan: cannot read the plan of $FAILING: its attach script failed" \
		"$WORK/failed.err" &&
	recording_dumps "$WORK/failed.rec" >"$WORK/failed.dumps" &&
	grep -q "^0 18 [1-9]" "$WORK/failed.dumps"
'

test_plan_success 'a recording is not written into sealed state' '
	load "$NAME" &&
	before=$(sha256sum "$EVENTLOG" | cut -d" " -f1) &&
	! plan "$NAME" --record "$EVENTLOG" >"$WORK/sealed.out" 2>"$WORK/sealed.err" &&
	grep -q "refusing to write sealed state" "$WORK/sealed.err" &&
	grep -q "upatch plan: cannot write the recording to $EVENTLOG" "$WORK/sealed.err" &&
	! test -s "$WORK/sealed.out" &&
	[ "$(sha256sum "$EVENTLOG" | cut -d" " -f1)" = "$before" ]
'

# status <want> <command>...: the command exits with that status.
status() {
	want=$1
	shift
	"$@" >/dev/null 2>"$WORK/status.err"
	[ $? -eq "$want" ]
}

test_plan_success 'a upatch without a script and one that is not loaded have no plan' '
	require_loaded "$PLAIN" &&
	status 1 plan "$PLAIN" &&
	grep -q "upatch plan: cannot read the plan of $PLAIN: it has no attach script" \
		"$WORK/status.err" &&
	status 1 plan "$NAME" &&
	grep -q "upatch plan: cannot read the plan of $NAME: the records of this boot do not hold the upatch" \
		"$WORK/status.err" &&
	status 2 plan &&
	grep -q "upatch plan: takes <name>" "$WORK/status.err" &&
	status 2 plan "bad/name"
'

test_done

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t4011 -- attest predict folds a refused link named with
# --event=link-refused into the register as a target does: the event is
# the documented hash over the payload, the device index, the category,
# the program and the upatch name, in the place the option has among the
# events, and a link no target records is a usage error.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
[ -x "$S" ] || test_skip_all "shirudo not built"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
W=$(mktemp -d) || exit 1
trap 'rm -rf "$W"' EXIT
head -c 700 /dev/urandom >"$W/cert.der"
PAYLOAD=4fdb179e6358b88ab55c81ca31643eff13435fc74b12a1178c3612aefcf9374a
LINK="uplink-filter=$PAYLOAD:xdp_main:7:xdp_device_occupied"

# fold.py <register> <name> <payload> <program> <ifindex> <category>:
# the register after the event of that refused link.
cat >"$W/fold.py" <<'EOF'
import hashlib, sys

register, name, payload, program, ifindex, category = sys.argv[1:7]
event = hashlib.sha256(b"shirudo-link-refused\0" + bytes.fromhex(payload) +
                       int(ifindex).to_bytes(4, "big") +
                       category.encode() + b"\0" + program.encode() + b"\0" +
                       name.encode()).digest()
print(hashlib.sha256(bytes.fromhex(register) + event).hexdigest())
EOF

predict() {
	"$S" attest predict --cert="$W/cert.der" "$@"
}

after() {
	predict "$@" | sed -n 's/^Register after events: *//p'
}

test_expect_success 'a refused link folds in as its documented event' '
	boot=$(predict | sed -n "s/^Register at boot: *//p") &&
	want=$(python3 "$W/fold.py" "$boot" uplink-filter "$PAYLOAD" xdp_main 7 xdp_device_occupied) &&
	[ "$(after --event="link-refused:$LINK")" = "$want" ]
'

test_expect_success 'a refused link folds in where it stands among the events' '
	loaded=$(after --event="load:uplink-filter=$PAYLOAD") &&
	want=$(python3 "$W/fold.py" "$loaded" uplink-filter "$PAYLOAD" xdp_main 7 xdp_device_occupied) &&
	[ "$(after --event="load:uplink-filter=$PAYLOAD" --event="link-refused:$LINK")" = "$want" ] &&
	[ "$(after --event="link-refused:$LINK" --event="load:uplink-filter=$PAYLOAD")" != "$want" ]
'

test_expect_success 'each field of a refused link changes the register' '
	base=$(after --event="link-refused:$LINK") &&
	for link in \
		"uplink-filte=$PAYLOAD:xdp_main:7:xdp_device_occupied" \
		"uplink-filter=$(printf %064d 0):xdp_main:7:xdp_device_occupied" \
		"uplink-filter=$PAYLOAD:xdp_mai:7:xdp_device_occupied" \
		"uplink-filter=$PAYLOAD:xdp_main:8:xdp_device_occupied" \
		"uplink-filter=$PAYLOAD:xdp_main:7:xdp_driver_refused"
	do
		other=$(after --event="link-refused:$link") &&
		[ -n "$other" ] && [ "$other" != "$base" ] || exit 1
	done
'

test_expect_success 'the JSON form carries the same register' '
	want=$(after --event="link-refused:$LINK") &&
	predict --json --event="link-refused:$LINK" >"$W/predict.json" &&
	[ "$(python3 -c "import json, sys; print(json.load(open(sys.argv[1]))[\"register_after_events\"])" "$W/predict.json")" = "$want" ]
'

test_expect_success 'a link no target records is a usage error' '
	for link in \
		"uplink-filter=$PAYLOAD" \
		"uplink-filter=$PAYLOAD:xdp_main:7" \
		"uplink-filter=$PAYLOAD:xdp_main:7:" \
		"uplink-filter=$PAYLOAD:xdp_main:7:not_a_category" \
		"uplink-filter=$PAYLOAD:xdp_main:7:xdp_device_occupied:" \
		"uplink-filter=$PAYLOAD:xdp_main:0:xdp_device_occupied" \
		"uplink-filter=$PAYLOAD:xdp_main:4294967296:xdp_device_occupied" \
		"uplink-filter=$PAYLOAD:xdp-main:7:xdp_device_occupied" \
		"uplink-filter=$PAYLOAD::7:xdp_device_occupied" \
		"uplink-filter=${PAYLOAD%a}:xdp_main:7:xdp_device_occupied"
	do
		status=0
		predict --event="link-refused:$link" >"$W/out" 2>"$W/err" || status=$?
		[ "$status" = 2 ] &&
		grep -q "^attest predict: --event .link-refused:.* is not link-refused:<name>=<hex>:<program>:<ifindex>:<category>\$" "$W/err" &&
		[ ! -s "$W/out" ] || exit 1
	done
'

test_done

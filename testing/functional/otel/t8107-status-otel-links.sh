#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t8107 -- status --otel sends the link table after a keepalive that
# names a hash no collector took this boot, in a request of its own. The
# record's string body hashes to the keepalive's attach_sha256, its rows
# are the device links with the upatch of each, and the keepalive counts
# the rows a pin holds and the rows that lack one. The same links send
# the keepalive alone, a link on another device sends the table again,
# and an attach script that fails leaves the keepalive without a table.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-xdp-virtual
command -v ip >/dev/null 2>&1 || test_skip_all "ip unavailable"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -s "$FIXTURES/$NAME.upatch" ] || test_skip_all "device fixture unavailable"
"$SHIRUDO_BIN" image update "$SHIRUDO_TEST_KEY_FIXTURES/config-otel" \
	>/dev/null 2>&1 || test_skip_all "cannot activate the config-otel image"
export SHIRUDO_TEST_OTEL_PORT=5444
W=$(mktemp -d) || exit 1
export NAME
TIMER_WAS_ACTIVE=0
systemctl is-active --quiet shirudo-keepalive.timer 2>/dev/null &&
	TIMER_WAS_ACTIVE=1

add_pair() {
	ip link add "$1" index "$2" type veth peer name "$3" index "$4" &&
		ip link set "$1" up && ip link set "$3" up
}

# Under the library's errexit a failing step would end the cleanup.
cleanup() {
	[ -s "$W/sink.pid" ] && kill "$(cat "$W/sink.pid")" 2>/dev/null || true
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$NAME.unload.upatch" \
		--no-precheck >/dev/null 2>&1 || true
	for dev in lnka lnkc xdpfail; do
		ip link del "$dev" >/dev/null 2>&1 || true
	done
	if [ "$TIMER_WAS_ACTIVE" = 1 ]; then
		systemctl start shirudo-keepalive.timer >/dev/null 2>&1 || true
	fi
	rm -rf "$W"
}
trap cleanup EXIT
# The timer's own keepalive would reach the sink first.
systemctl stop shirudo-keepalive.timer >/dev/null 2>&1 || true
systemctl stop shirudo-keepalive.service >/dev/null 2>&1 || true

# status --otel against a sink that takes every request: the keepalive
# in $W/$1.json and a link table that follows it in $W/$1.json.2.
send_keepalive() {
	rm -f "$W/port"
	python3 helper/otel-mock.py all "$W/port" "$W/$1.json" \
		"$W/$1.meta" &
	echo "$!" >"$W/sink.pid"
	i=0
	while test ! -s "$W/port" && test "$i" -lt 100; do
		sleep .05
		i=$((i + 1))
	done
	"$SHIRUDO_BIN" status --otel >/dev/null 2>"$W/$1.err" || return 1
	kill "$(cat "$W/sink.pid")" || return 1
	wait "$(cat "$W/sink.pid")" || return 1
	rm -f "$W/sink.pid"
}

# keys.py <request>: the three link table keys of the keepalive body in
# it, as one JSON line.
cat >"$W/keys.py" <<'EOF'
import json, sys

scope, = json.load(open(sys.argv[1]))["resourceLogs"][0]["scopeLogs"]
record, = scope["logRecords"]
assert record["eventName"] == "shirudo.keepalive", record["eventName"]
body = json.loads(record["body"]["stringValue"])
print(json.dumps([body["attach_sha256"], body["attach_count"],
                  body["attach_missing"]]))
EOF

# table.py <request> <keys>: fails unless the request is the link table
# those keys of a keepalive name; prints the rows of $NAME on the
# devices of this test, one a line, as device, index and state.
cat >"$W/table.py" <<'EOF'
import hashlib, json, os, sys

ROW = ["upatch", "program", "section", "ifindex", "device", "state",
       "position", "reason"]
PINNED = ("attached", "unplanned", "away")

sha256, attached, missing = json.load(open(sys.argv[2]))
scope, = json.load(open(sys.argv[1]))["resourceLogs"][0]["scopeLogs"]
assert scope["scope"]["name"] == "shirudo.upatch.attach", scope["scope"]
record, = scope["logRecords"]
assert record["eventName"] == "shirudo.upatch.attach.table", record
assert (record["severityNumber"], record["severityText"]) == (9, "INFO")
assert list(record["body"]) == ["stringValue"], record["body"]
text = record["body"]["stringValue"]
assert hashlib.sha256(text.encode()).hexdigest() == sha256, sha256
assert record["attributes"] == [{"key": "shirudo.attach.sha256",
                                 "value": {"stringValue": sha256}}], record
table = json.loads(text, object_pairs_hook=list)
assert [key for key, _ in table] == ["schema", "links"], table
assert table[0][1] == "shirudo.attach/1", table[0]
rows = table[1][1]
assert all([key for key, _ in row] == ROW for row in rows), rows
rows = [dict(row) for row in rows]
assert [row["upatch"] for row in rows] == \
    sorted(row["upatch"] for row in rows), rows
assert sum(row["state"] in PINNED for row in rows) == attached, rows
assert sum(row["state"] not in PINNED for row in rows) == missing, rows
for row in rows:
    if row["upatch"] == os.environ["NAME"] and \
       str(row["device"]).startswith("lnk"):
        assert row["program"] == "xdp_virtual", row
        print(row["device"], row["ifindex"], row["state"])
EOF

test_expect_success 'a keepalive that names a new link table is followed by the table' '
	add_pair lnka 30040 lnkb 30041 &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$NAME.upatch" --no-precheck &&
	send_keepalive one &&
	python3 "$W/keys.py" "$W/one.json" >"$W/one.keys" &&
	python3 "$W/table.py" "$W/one.json.2" "$W/one.keys" >"$W/one.rows" &&
	[ "$(cat "$W/one.rows")" = "lnka 30040 attached" ] &&
	! [ -e "$W/one.json.3" ]
'

test_expect_success 'the same links send the keepalive alone' '
	send_keepalive two &&
	python3 "$W/keys.py" "$W/two.json" >"$W/two.keys" &&
	cmp "$W/one.keys" "$W/two.keys" &&
	! [ -e "$W/two.json.2" ]
'

test_expect_success 'a link on another device sends the table again' '
	add_pair lnkc 30042 lnkd 30043 &&
	"$SHIRUDO_BIN" upatch reconcile &&
	send_keepalive three &&
	python3 "$W/keys.py" "$W/three.json" >"$W/three.keys" &&
	! cmp -s "$W/one.keys" "$W/three.keys" &&
	python3 "$W/table.py" "$W/three.json.2" "$W/three.keys" >"$W/three.rows" &&
	printf "%s\n" "lnka 30040 attached" "lnkc 30042 attached" >"$W/want" &&
	cmp "$W/want" "$W/three.rows"
'

test_expect_success 'an attach script that fails leaves the keepalive without a link table' '
	ip link add xdpfail type veth peer name xdpfailp &&
	send_keepalive four &&
	[ "$(python3 "$W/keys.py" "$W/four.json")" = "[null, 0, 0]" ] &&
	! [ -e "$W/four.json.2" ] &&
	ip link del xdpfail &&
	send_keepalive five &&
	python3 "$W/keys.py" "$W/five.json" >"$W/five.keys" &&
	cmp "$W/three.keys" "$W/five.keys" &&
	! [ -e "$W/five.json.2" ]
'

test_done

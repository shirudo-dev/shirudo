#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3124 -- `upatch map --all --otel` sends one log record for each loaded
# upatch whose attach script names an export function: the table the
# function returns over the links shirudo found, under an event name of
# its own. The same devices give the same record, a link a device
# refuses is in it with its reason, a upatch whose script names no such
# function sends none, and a function that fails costs its record and
# the status of the command.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-xdp-virtual
CONFLICT=shirudo-test-xdp-conflict
SILENT=shirudo-test-tcx-a
command -v ip >/dev/null 2>&1 || test_skip_all "ip unavailable"
command -v python3 >/dev/null 2>&1 || test_skip_all "python3 unavailable"
for name in "$NAME" "$CONFLICT" "$SILENT"; do
	[ -s "$FIXTURES/$name.upatch" ] || test_skip_all "device fixture unavailable"
done

WORK=$(mktemp -d)
SERVER=
export WORK

load() {
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$1.upatch" --no-precheck
}

unload() {
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$1.unload.upatch" --no-precheck
}

add_pair() {
	ip link add "$1" index "$2" type veth peer name "$3" index "$4" &&
		ip link set "$1" up && ip link set "$3" up
}

cleanup() {
	for name in "$NAME" "$CONFLICT" "$SILENT"; do
		unload "$name" >/dev/null 2>&1 || true
	done
	for dev in xdpa xdpc tcxt0; do
		ip link del "$dev" >/dev/null 2>&1 || true
	done
}

restore() {
	cleanup
	[ -z "$SERVER" ] || kill "$SERVER" >/dev/null 2>&1 || true
	[ -z "$SERVER" ] || wait "$SERVER" 2>/dev/null || true
	rm -rf "$WORK"
}
trap restore EXIT

# A collector that keeps every request it is sent, one a line.
cat >"$WORK/collector.py" <<'EOF'
import gzip, http.server, pathlib, sys

port_file, requests = sys.argv[1:3]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        with open(requests, "ab") as out:
            out.write(body.replace(b"\n", b" ") + b"\n")
        reply = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *args):
        pass

server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
pathlib.Path(port_file).write_text(str(server.server_port))
server.serve_forever()
EOF

# records <requests>: the link records among them, each as the name of
# its upatch and the table of its body, the devices by name.
cat >"$WORK/records.py" <<'EOF'
import json, sys

def plain(value):
    if "kvlistValue" in value:
        return {kv["key"]: plain(kv["value"])
                for kv in value["kvlistValue"]["values"]}
    if "arrayValue" in value:
        return [plain(item) for item in value["arrayValue"]["values"]]
    if "intValue" in value:
        return int(value["intValue"])
    for kind in ("stringValue", "boolValue", "doubleValue"):
        if kind in value:
            return value[kind]
    raise SystemExit("unknown value %r" % value)

for line in open(sys.argv[1], encoding="utf-8"):
    for resource in json.loads(line).get("resourceLogs", []):
        for scope in resource["scopeLogs"]:
            for record in scope["logRecords"]:
                if record["eventName"] != "shirudo.upatch.attach.export":
                    continue
                assert scope["scope"]["name"] == "shirudo.upatch.attach", scope
                assert record["severityText"] == "INFO", record
                (attribute,) = record["attributes"]
                assert attribute["key"] == "shirudo.upatch.name", attribute
                body = plain(record["body"])
                devices = {dev.pop("name"): dev for dev in body["devices"]}
                print(attribute["value"]["stringValue"],
                      json.dumps(devices, sort_keys=True))
EOF

# bodies <requests>: the body of each link record among them, as sent.
cat >"$WORK/bodies.py" <<'EOF'
import json, sys

for line in open(sys.argv[1], encoding="utf-8"):
    for resource in json.loads(line).get("resourceLogs", []):
        for scope in resource["scopeLogs"]:
            for record in scope["logRecords"]:
                if record["eventName"] == "shirudo.upatch.attach.export":
                    print(json.dumps(record["body"]))
EOF

# device <upatch> <device>: what the record of the upatch says of it.
cat >"$WORK/device.py" <<'EOF'
import json, sys

for line in open(sys.argv[1], encoding="utf-8"):
    upatch, devices = line.split(" ", 1)
    if upatch == sys.argv[2]:
        print(json.dumps(json.loads(devices).get(sys.argv[3]), sort_keys=True))
EOF

python3 "$WORK/collector.py" "$WORK/port" "$WORK/requests" &
SERVER=$!
tries=0
while [ ! -s "$WORK/port" ] && [ "$tries" -lt 250 ]; do
	tries=$((tries + 1))
	sleep .02
done
[ -s "$WORK/port" ] || test_skip_all "the collector did not start"
PORT=$(cat "$WORK/port")
export PORT

# One export of everything, which drains no map of a upatch an earlier
# test left loaded: its status in $WORK/status and the link records it
# sent in $WORK/records.
export_all() {
	true >"$WORK/requests"
	status=0
	"$SHIRUDO_BIN" upatch map --all --peek --otel \
		--otel-endpoint="http://127.0.0.1:$PORT" >/dev/null 2>"$WORK/export.err" ||
		status=$?
	printf '%s\n' "$status" >"$WORK/status"
	python3 "$WORK/records.py" "$WORK/requests" >"$WORK/records"
}

# An export that ends as the one before any upatch of this test was
# loaded: the maps of what earlier tests left loaded decide that status,
# and no link record adds to it.
export_clean() {
	export_all && cmp -s "$WORK/status" "$WORK/base" &&
		! grep -q "link record" "$WORK/export.err"
}

device() {
	python3 "$WORK/device.py" "$WORK/records" "$1" "$2"
}

test_export_success() {
	cleanup
	test_expect_success "$@"
}

test_export_success 'an export of what earlier tests left loaded sends no link record' '
	export_all &&
	cp "$WORK/status" "$WORK/base" &&
	grep -qx "[01]" "$WORK/base" &&
	! [ -s "$WORK/records" ]
'

test_export_success 'the fixture names its export function' '
	"$SHIRUDO_BIN" upatch info "$FIXTURES/$NAME.upatch" | grep -q "^  Export: *export\$" &&
	"$SHIRUDO_BIN" upatch info "$FIXTURES/$SILENT.upatch" | grep -q "^  Export: *none\$"
'

test_export_success 'a upatch whose script names an export function sends its link record' '
	add_pair xdpa 30000 xdpb 30001 &&
	load "$NAME" &&
	export_clean &&
	[ "$(grep -c "^$NAME " "$WORK/records")" = 1 ] &&
	[ "$(wc -l <"$WORK/records")" = 1 ] &&
	[ "$(device "$NAME" xdpa)" = "{\"ifindex\": 30000, \"kind\": \"veth\", \"links\": [{\"program\": \"xdp_virtual\", \"state\": \"attached\"}], \"selected\": true}" ] &&
	[ "$(device "$NAME" xdpb)" = "{\"ifindex\": 30001, \"kind\": \"veth\", \"links\": [], \"selected\": false}" ]
'

test_export_success 'the same devices give the same record' '
	add_pair xdpa 30000 xdpb 30001 &&
	load "$NAME" &&
	export_clean &&
	python3 "$WORK/bodies.py" "$WORK/requests" >"$WORK/first" &&
	[ "$(wc -l <"$WORK/first")" = 1 ] &&
	for run in 1 2 3 4; do
		export_clean &&
		python3 "$WORK/bodies.py" "$WORK/requests" >"$WORK/again" &&
		cmp "$WORK/first" "$WORK/again" || exit 1
	done
'

test_export_success 'a link a device refuses is in the record with its reason' '
	add_pair xdpa 30000 xdpb 30001 &&
	load "$NAME" &&
	ip link del xdpa &&
	add_pair xdpc 30010 xdpd 30011 &&
	load "$CONFLICT" &&
	"$SHIRUDO_BIN" upatch reconcile &&
	export_clean &&
	[ "$(wc -l <"$WORK/records")" = 2 ] &&
	[ "$(device "$CONFLICT" xdpc)" = "{\"ifindex\": 30010, \"kind\": \"veth\", \"links\": [{\"program\": \"xdp_virtual\", \"state\": \"attached\"}], \"selected\": true}" ] &&
	[ "$(device "$NAME" xdpc)" = "{\"ifindex\": 30010, \"kind\": \"veth\", \"links\": [{\"program\": \"xdp_virtual\", \"reason\": \"another XDP program attached\", \"state\": \"refused\"}], \"selected\": true}" ]
'

test_export_success 'a upatch whose script names no export function sends no record' '
	ip link add tcxt0 type veth peer name tcxp0 &&
	load "$SILENT" &&
	export_clean &&
	! [ -s "$WORK/records" ]
'

test_export_success 'an export function that fails costs its record and the status' '
	add_pair xdpa 30000 exportfail 30001 &&
	load "$NAME" &&
	export_all &&
	grep -qx 1 "$WORK/status" &&
	! [ -s "$WORK/records" ] &&
	grep -q "attach script: .*a device is named exportfail" "$WORK/export.err" &&
	grep -q "upatch map: the link record of $NAME is not exported: its attach script failed" "$WORK/export.err" &&
	ip link del xdpa &&
	export_clean &&
	[ "$(grep -c "^$NAME " "$WORK/records")" = 1 ]
'

test_done

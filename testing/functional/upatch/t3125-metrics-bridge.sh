#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3125 -- the metrics-bridge upatch of upatches/metrics-bridge counts what
# a JVM sends with a stat() of /.shirudo-m/v2/<kind>/<nonce>/<name>/<n>,
# a path that never exists, under the nonce its first report bound: a
# counter adds n and a gauge keeps the last n, each with the cgroup of
# the JVM, through the decoder of shirudo's own map export. A process
# that maps no libjvm.so, a child that shares the mapping, a report under
# another nonce and a name the bridge does not allow are counted as
# unauthorized; a report that breaks a rule of the path as rejected. A
# load of the bridge gives the JVMs running an empty slot, which the next
# report binds. Ordinary lookups do not report, a read takes no value
# away, and after the unload a report counts nowhere.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
METRICS=metrics-bridge
WORK=$(mktemp -d)

for f in "$FIXTURES/$METRICS.upatch" "$FIXTURES/$METRICS.unload.upatch"; do
	[ -s "$f" ] || test_skip_all "missing fixture $f"
done

restore() {
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$METRICS.unload.upatch" \
		>/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap restore EXIT HUP INT TERM

map() {
	"$SHIRUDO_BIN" upatch map "$METRICS" "$1" --json --peek 2>/dev/null
}

# values <table>: each data point of the table as "<name> <attributes> <value>".
values() {
	map "$1" | python3 -c '
import json, sys
for m in json.load(sys.stdin):
    kind = m.get("sum") or m["gauge"]
    for p in kind["dataPoints"]:
        attrs = sorted((a["key"], json.dumps(a["value"])) for a in p["attributes"])
        print(m["name"], attrs, p["asInt"])
'
}

test_expect_success 'metrics-bridge loads' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$METRICS.upatch" >/dev/null
'

test_expect_success 'a JVM binds its nonce with its first report, and only it counts' '
	python3 fixtures/java-metrics-reports.py "$SHIRUDO_BIN" "$FIXTURES" "$WORK"
'

test_expect_success 'the data points have the count, the gauge and the cgroup of the JVM' '
	cgroup=$(sed -n "s/^0:://p" /proc/self/cgroup) &&
	id=$(stat -c %i "/sys/fs/cgroup$cgroup") &&
	map metrics >"$WORK/metrics.json" &&
	python3 - "$WORK/metrics.json" "$id" <<-PY
	import json, sys
	metrics = {m["name"]: m for m in json.load(open(sys.argv[1], encoding="utf-8"))}
	assert len(metrics) == 2, metrics
	for name, kind, value in [("pin_rewrites", "sum", 3), ("mode_strict", "gauge", 1)]:
	    points = metrics["shirudo.app.pqctls." + name][kind]["dataPoints"]
	    assert len(points) == 1, points
	    assert int(points[0]["asInt"]) == value, points
	    attrs = {a["key"]: a["value"] for a in points[0]["attributes"]}
	    assert str(attrs["cgroup_id"]["intValue"]) == sys.argv[2], attrs
	PY
'

test_expect_success 'a read takes nothing away' '
	values metrics >"$WORK/first" &&
	values metrics >"$WORK/second" &&
	test -s "$WORK/first" &&
	cmp "$WORK/first" "$WORK/second"
'

test_expect_success 'ordinary lookups and near misses report nothing' '
	values metric_stats >"$WORK/stats" &&
	{
		stat /etc/passwd
		stat /.shirudo-m/v1/c/0123456789abcdef/pqctls.pin_rewrites/1
		stat /tmp/.shirudo-m/v2/c/0123456789abcdef0123456789abcdef/pqctls.pin_rewrites/1
		:
	} >/dev/null 2>&1 &&
	values metric_stats >"$WORK/stats.after" &&
	cmp "$WORK/stats" "$WORK/stats.after"
'

test_expect_success 'metrics-bridge unloads, and a report then counts nowhere' '
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$METRICS.unload.upatch" \
		>/dev/null 2>&1 &&
	{ stat /.shirudo-m/v2/c/0123456789abcdef0123456789abcdef/pqctls.pin_rewrites/1; :; } \
		>/dev/null 2>&1 &&
	! map metrics >"$WORK/after.json"
'

test_done

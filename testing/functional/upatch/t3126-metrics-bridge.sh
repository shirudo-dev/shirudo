#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3126 -- the metrics-bridge upatch of upatches/metrics-bridge counts what a
# reporter sends with a stat() of /.shirudo-m/v1/<kind>/<key>/<name>/<n>, a
# path that never exists: a counter adds n and a gauge keeps the last n,
# each with the cgroup of the reporter, through the decoder of shirudo's
# own map export. The fixture is built with two reporters, one for every
# name and one for the names that begin with scoped. A report with a key
# that is not listed, or with a name outside the prefix of its key, is
# counted as unauthorized and kept nowhere. A report that breaks a rule
# of the path is counted as rejected, ordinary lookups do not report, and
# a read takes no value away. After the unload a report counts
# nowhere.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
METRICS=metrics-bridge
PREFIX=/.shirudo-m/v1
WORK=$(mktemp -d)

for f in "$FIXTURES/$METRICS.upatch" "$FIXTURES/$METRICS.unload.upatch" \
	"$FIXTURES/$METRICS.keys"; do
	[ -s "$f" ] || test_skip_all "missing fixture $f"
done
# METRICS_KEY may report every name, METRICS_SCOPED_KEY the names that
# begin with scoped.
. "$FIXTURES/$METRICS.keys"

restore() {
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$METRICS.unload.upatch" \
		>/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap restore EXIT HUP INT TERM

# report <path>: the call a reporter makes.
report() {
	stat "$1" >/dev/null 2>&1 || true
}

map() {
	"$SHIRUDO_BIN" upatch map "$METRICS" "$1" --json --peek 2>/dev/null
}

# value <name>: the value of the metric of that name, added over cgroups,
# or 0 when the decoder returned none.
value() {
	map metrics | python3 -c '
import json, sys
doc = json.load(sys.stdin)
metrics = doc if isinstance(doc, list) else doc["metrics"]
total = 0
for m in metrics:
    if m["name"] != "shirudo.app." + sys.argv[1]:
        continue
    kind = m.get("sum") or m["gauge"]
    total += sum(int(p["asInt"]) for p in kind["dataPoints"])
print(total)
' "$1"
}

# outcome <outcome>: the count of reports with that outcome.
outcome() {
	map metric_stats | python3 -c '
import json, sys
doc = json.load(sys.stdin)
metrics = doc if isinstance(doc, list) else doc["metrics"]
for m in metrics:
    for p in m["sum"]["dataPoints"]:
        if p["attributes"][0]["value"]["stringValue"] == sys.argv[1]:
            print(int(p["asInt"]))
            sys.exit(0)
sys.exit(1)
' "$1"
}

test_expect_success 'metrics-bridge loads' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$METRICS.upatch" \
		>/dev/null 2>&1
'

test_expect_success 'a counter adds what a stat() of its path reports' '
	report "$PREFIX/c/$METRICS_KEY/t3126.hits/3" &&
	report "$PREFIX/c/$METRICS_KEY/t3126.hits/4" &&
	test "$(value t3126.hits)" = 7
'

test_expect_success 'a gauge keeps the last value reported' '
	report "$PREFIX/g/$METRICS_KEY/t3126.depth/9" &&
	report "$PREFIX/g/$METRICS_KEY/t3126.depth/2" &&
	test "$(value t3126.depth)" = 2
'

test_expect_success 'the data point names the cgroup of the reporter' '
	cgroup=$(sed -n "s/^0:://p" /proc/self/cgroup) &&
	id=$(stat -c %i "/sys/fs/cgroup$cgroup") &&
	map metrics | python3 -c "
import json, sys
doc = json.load(sys.stdin)
metrics = doc if isinstance(doc, list) else doc[\"metrics\"]
want = sys.argv[1]
for m in metrics:
    if m[\"name\"] == \"shirudo.app.t3126.hits\":
        for p in m[\"sum\"][\"dataPoints\"]:
            attr = {a[\"key\"]: a[\"value\"] for a in p[\"attributes\"]}
            sys.exit(0 if str(attr[\"cgroup_id\"][\"intValue\"]) == want else 1)
sys.exit(1)
" "$id"
'

test_expect_success 'a read takes nothing away' '
	test "$(value t3126.hits)" = 7 &&
	test "$(value t3126.hits)" = 7
'

test_expect_success 'a report that breaks a rule of the path is rejected' '
	before=$(outcome rejected) &&
	report "$PREFIX/c/$METRICS_KEY/Bad-Name/1" &&
	report "$PREFIX/c/$METRICS_KEY/t3126.hits/x" &&
	report "$PREFIX/x/$METRICS_KEY/t3126.hits/1" &&
	report "$PREFIX/c/t3126.hits/1" &&
	test "$(($(outcome rejected) - before))" = 4 &&
	test "$(value t3126.hits)" = 7
'

test_expect_success 'a key that is not listed is unauthorized and counts nowhere' '
	before=$(outcome unauthorized) &&
	rejected=$(outcome rejected) &&
	report "$PREFIX/c/0000000000000000/t3126.hits/1" &&
	report "$PREFIX/g/ffffffffffffffff/t3126.depth/1" &&
	test "$(($(outcome unauthorized) - before))" = 2 &&
	test "$(outcome rejected)" = "$rejected" &&
	test "$(value t3126.hits)" = 7 &&
	test "$(value t3126.depth)" = 2
'

test_expect_success 'a key reports the names of its prefix and no others' '
	before=$(outcome unauthorized) &&
	report "$PREFIX/c/$METRICS_SCOPED_KEY/scoped.ok/5" &&
	report "$PREFIX/c/$METRICS_SCOPED_KEY/t3126.hits/1" &&
	report "$PREFIX/c/$METRICS_SCOPED_KEY/scoped/1" &&
	test "$(value scoped.ok)" = 5 &&
	test "$(($(outcome unauthorized) - before))" = 2 &&
	test "$(value t3126.hits)" = 7
'

test_expect_success 'ordinary lookups and near misses report nothing' '
	accepted=$(outcome accepted) &&
	rejected=$(outcome rejected) &&
	report /etc/passwd &&
	report /.shirudo-m/v2/c/t3126.hits/1 &&
	report "/tmp$PREFIX/c/$METRICS_KEY/t3126.hits/1" &&
	test "$(outcome accepted)" = "$accepted" &&
	test "$(outcome rejected)" = "$rejected"
'

test_expect_success 'a name of every length is accepted' '
	accepted=$(outcome accepted) &&
	len=1 &&
	while [ "$len" -le 47 ]; do
		report "$PREFIX/c/$METRICS_KEY/$(printf "x%0*d" $((len - 1)) 0 | tr 0 y)/1"
		len=$((len + 1))
	done &&
	test "$(($(outcome accepted) - accepted))" = 47
'

test_expect_success 'metrics-bridge unloads, and a report then counts nowhere' '
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$METRICS.unload.upatch" \
		>/dev/null 2>&1 &&
	report "$PREFIX/c/$METRICS_KEY/t3126.hits/1" &&
	! map metrics >"$WORK/after.json"
'

test_done

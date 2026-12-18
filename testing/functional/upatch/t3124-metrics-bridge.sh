#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3124 -- a java-watch process registration supplies a nonce to the metrics
# bridge. Reloading the bridge keeps the registered nonce valid.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
WORK=$(mktemp -d)

restore() {
	for upatch in metrics-bridge java-watch metrics-test-agent; do
		"$SHIRUDO_BIN" upatch unload "$FIXTURES/$upatch.unload.upatch" >/dev/null 2>&1 || true
	done
	rm -rf "$WORK"
}
trap restore EXIT HUP INT TERM

for upatch in metrics-bridge java-watch metrics-test-agent; do
	[ -s "$FIXTURES/$upatch.upatch" ] && [ -s "$FIXTURES/$upatch.unload.upatch" ] ||
		test_skip_all "missing fixture $upatch"
done

test_expect_success 'the signed bridge, watcher and shield load' '
	"$SHIRUDO_BIN" upatch load "$FIXTURES/java-watch.upatch" &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/metrics-bridge.upatch" &&
	"$SHIRUDO_BIN" upatch load "$FIXTURES/metrics-test-agent.upatch"
'

test_expect_success 'registration survives bridge reload and rejects unrelated reporters' '
	python3 fixtures/java-metrics-reports.py "$SHIRUDO_BIN" "$FIXTURES" "$WORK"
'

test_expect_success 'decoded shield metrics have the count, gauge and cgroup of the reporter' '
	cgroup=$(sed -n "s/^0:://p" /proc/self/cgroup) &&
	id=$(stat -c %i "/sys/fs/cgroup$cgroup") &&
	"$SHIRUDO_BIN" upatch map metrics-bridge metrics --json --peek |
	python3 -c "
import json, sys
metrics = {m[\"name\"]: m for m in json.load(sys.stdin)}
assert len(metrics) == 2, metrics
for name, kind, value in [(\"pin_rewrites\", \"sum\", 3), (\"mode_strict\", \"gauge\", 1)]:
    points = metrics[\"shirudo.app.pqctls.\" + name][kind][\"dataPoints\"]
    assert len(points) == 1, points
    point = points[0]
    assert int(point[\"asInt\"]) == value, point
    attrs = {a[\"key\"]: a[\"value\"] for a in point[\"attributes\"]}
    assert str(attrs[\"cgroup_id\"][\"intValue\"]) == sys.argv[1], attrs
" "$id"
'

test_done

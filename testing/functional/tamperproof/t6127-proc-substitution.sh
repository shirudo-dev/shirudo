#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t6127 -- the config image's settings, keys and registries were read
# through /proc/self/fd/<n>/... path strings, and /proc is root's to
# replace in a mount namespace of its own, or to mount over under
# /proc/<pid>/fd before the exec: a tree of root's with an entry for
# every descriptor number put root's shirudo.conf in effect, here with
# an eventlog limit that refuses every load. Every read must go through
# the verified root's descriptor, so a load under such a tree behaves
# as one without it. The binary of a uprobe is named to the kernel by
# its descriptor's entry too: under a tree whose entries all lead to a
# copy of the binary, the probe must still go into the file the signed
# path names, and a link of a plan into the file its plan names.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v unshare >/dev/null 2>&1 || test_skip_all "no unshare"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-lifecycle
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
PIN="/run/shirudo/bpffs/upatches/$NAME"
UPROBE=shirudo-test-uprobe
UPROBE_PIN="/run/shirudo/bpffs/upatches/$UPROBE"
TARGET="$FIXTURES/shirudo-test-uprobe-target"
RUNTIME=/tmp/shirudo-test-uprobe-target
PLAN=shirudo-test-uprobe-plan
PLAN_PIN="/run/shirudo/bpffs/upatches/$PLAN"
# The directory testing/fixtures/uprobe-plan.lua names.
PLAN_DIR=/tmp/shirudo-uprobe-plan
[ -s "$LOAD" ] && [ -s "$UNLOAD" ] || test_skip_all "missing lifecycle fixture"
[ -s "$FIXTURES/$UPROBE.upatch" ] && [ -s "$FIXTURES/$UPROBE.unload.upatch" ] &&
	[ -s "$TARGET" ] || test_skip_all "missing uprobe fixture"
[ ! -e "$PIN" ] || test_skip_all "$NAME is loaded"
[ ! -e "$UPROBE_PIN" ] || test_skip_all "$UPROBE is loaded"
[ -s "$FIXTURES/$PLAN.upatch" ] && [ -s "$FIXTURES/$PLAN.unload.upatch" ] ||
	test_skip_all "missing uprobe-plan fixture"
[ ! -e "$PLAN_PIN" ] || test_skip_all "$PLAN is loaded"
W=/tmp/t6127
rm -rf "$W"
mkdir -p "$W"

cleanup() {
	if [ -e "$PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || true
	fi
	if [ -e "$UPROBE_PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$FIXTURES/$UPROBE.unload.upatch" \
			>/dev/null 2>&1 || true
	fi
	if [ -e "$PLAN_PIN" ]; then
		"$SHIRUDO_BIN" upatch unload "$FIXTURES/$PLAN.unload.upatch" \
			>/dev/null 2>&1 || true
	fi
	rm -rf "$W" "$PLAN_DIR"
}
trap cleanup EXIT

# hits <upatch>: the calls its probe counted.
hits() {
	"$SHIRUDO_BIN" upatch get "$1" --json >"$W/get.json" &&
	python3 - "$W/get.json" <<'PY'
import json
import sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
hits = next(m for m in doc["upatch"]["maps"] if m["name"] == "hits")
print(int(hits["entries"][0]["value"], 0))
PY
}

# The real /proc stays reachable under the tree for everything but the
# descriptor entries, which all lead to $2: root's configuration, or
# root's copy of a binary.
cat >"$W/fake.sh" <<'SH'
set -e
W=$1
to=$2
mount --make-rprivate /
mount -t tmpfs tmpfs "$W/proc"
mkdir -p "$W/proc/real" "$W/proc/self/fd" "$W/proc/conf/etc/shirudo"
mount --bind /proc "$W/proc/real"
printf 'eventlog.max_bytes = 1\n' >"$W/proc/conf/etc/shirudo/shirudo.conf"
n=3
while [ "$n" -le 64 ]; do
	ln -s "$to" "$W/proc/self/fd/$n"
	n=$((n + 1))
done
for e in exe mounts mountinfo status stat maps cmdline environ; do
	ln -s "$W/proc/real/self/$e" "$W/proc/self/$e"
done
for e in sys filesystems modules config.gz uptime meminfo; do
	ln -s "$W/proc/real/$e" "$W/proc/$e"
done
mount --bind "$W/proc" /proc
shift 2
exec "$@"
SH
mkdir -p "$W/proc"

test_expect_success 'a load under a substituted /proc takes the image configuration' '
	rc=0; unshare -m sh "$W/fake.sh" "$W" "$W/proc/conf" \
		"$SHIRUDO_BIN" upatch load "$LOAD" \
		>/dev/null 2>"$W/err" || rc=$?;
	! grep -q "eventlog.max_bytes=1" "$W/err" &&
	[ "$rc" = 0 ] &&
	[ -e "$PIN/link" ]
'

test_expect_success 'and the same unload under it' '
	unshare -m sh "$W/fake.sh" "$W" "$W/proc/conf" \
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" \
		>/dev/null 2>&1 &&
	[ ! -e "$PIN" ]
'

test_expect_success 'a uprobe loaded under it goes into the file its path names' '
	cp "$TARGET" "$RUNTIME" &&
	cp "$TARGET" "$W/copy" &&
	unshare -m sh "$W/fake.sh" "$W" "$W/copy" \
		"$SHIRUDO_BIN" upatch load "$FIXTURES/$UPROBE.upatch" \
		>/dev/null 2>&1 &&
	[ -e "$UPROBE_PIN/link" ] &&
	"$W/copy" &&
	[ "$(hits "$UPROBE")" = 0 ] &&
	"$RUNTIME" &&
	[ "$(hits "$UPROBE")" = 1 ]
'

test_expect_success 'and so does a link of a plan loaded under it' '
	mkdir -p "$PLAN_DIR" &&
	cp "$TARGET" "$PLAN_DIR/target" &&
	chmod 0755 "$PLAN_DIR/target" &&
	unshare -m sh "$W/fake.sh" "$W" "$W/copy" \
		"$SHIRUDO_BIN" upatch load "$FIXTURES/$PLAN.upatch" \
		>/dev/null 2>&1 &&
	[ -e "$PLAN_PIN/uprobe_prog_0" ] &&
	"$W/copy" &&
	[ "$(hits "$PLAN")" = 0 ] &&
	"$PLAN_DIR/target" &&
	[ "$(hits "$PLAN")" = 1 ]
'

test_done

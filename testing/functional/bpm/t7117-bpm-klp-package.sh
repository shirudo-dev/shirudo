#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7117 -- a package of a klp upatch and a BPF upatch that watches its
# livepatch in its module, the observer's name sorting first: bpm install
# loads the livepatch and then the observer, which sees each read the
# livepatch answers, and bpm uninstall unloads the observer and then the
# livepatch.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

PKG=shirudo-test-klp-package
VERSION=1.0.0
BEE="$SHIRUDO_TEST_FIXTURES_DIR/$PKG-$VERSION.bee"
[ -s "$BEE" ] || test_skip_all "missing fixture $BEE"
[ -d /sys/kernel/livepatch ] || test_skip_all "the kernel has no livepatch support"

WORK=$(mktemp -d)
REPO=$WORK/registry/test/$PKG
REF=oci://127.0.0.1:5443/test/$PKG:$VERSION
OBSERVER=klp-a-observer
TREE_SERVER_PID=

cleanup() {
	"$SHIRUDO_BIN" bpm uninstall "$PKG" >/dev/null 2>&1 || true
	tree_registry_stop
	rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$REPO/manifests" "$REPO/blobs"
digest=sha256:$(sha256sum "$BEE" | cut -d' ' -f1)
size=$(wc -c <"$BEE")
cp "$BEE" "$REPO/blobs/$digest"
cat >"$REPO/manifests/$VERSION" <<EOF
{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.shirudo.bpm.package.v1+gzip",
"digest":"$digest","size":$size}]}
EOF
tree_registry_start "$WORK/registry" "$WORK"
export BPM_OCI_SCHEME=http NO_PROXY=127.0.0.1 no_proxy=127.0.0.1

# The type and upatch name of each record after line $1 of the eventlog.
events_after() {
	tail -n +"$(($1 + 1))" /var/lib/shirudo/eventlog | python3 -c '
import json, sys
for line in sys.stdin:
    r = json.loads(line)
    print(r["type"], r.get("upatch", {}).get("name", ""))'
}

test_expect_success 'install loads the livepatch, then its observer' '
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	"$SHIRUDO_BIN" bpm install "$REF" >/dev/null 2>&1 &&
	grep -qx "shirudo klp test a" /proc/cmdline &&
	[ -e /run/shirudo/bpffs/upatches/$OBSERVER/link_0 ] &&
	events_after "$before" >"$WORK/events" &&
	printf "klp_load shirudo-klp-test-a\nupatch_load %s\n" "$OBSERVER" |
		cmp - "$WORK/events"
'

test_expect_success 'the observer sees each read the livepatch answers' '
	for i in 1 2; do
		grep -qx "shirudo klp test a" /proc/cmdline || return 1
	done &&
	"$SHIRUDO_BIN" upatch get "$OBSERVER" --json >"$WORK/get.json" &&
	python3 - "$WORK/get.json" <<-PY
	import json, sys
	maps = json.load(open(sys.argv[1]))["upatch"]["maps"]
	seen = next(m for m in maps if m["name"] == "seen")
	values = {int(e["key"]): int(str(e["value"]), 0)
	          for e in seen["entries"]}
	assert values[0] >= 2 and values[1] == values[0], values
	PY
'

test_expect_success 'uninstall unloads the observer, then the livepatch' '
	before=$(wc -l </var/lib/shirudo/eventlog) &&
	"$SHIRUDO_BIN" bpm uninstall "$PKG" >/dev/null 2>&1 &&
	! grep -q "shirudo klp test" /proc/cmdline &&
	[ ! -e /sys/module/shirudo_klp_test_a ] &&
	events_after "$before" >"$WORK/events" &&
	printf "upatch_unload %s\nklp_unload shirudo-klp-test-a\n" "$OBSERVER" |
		cmp - "$WORK/events"
'

test_done

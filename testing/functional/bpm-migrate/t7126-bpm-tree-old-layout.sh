#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7126 -- a node joins a tree whose reference names a signed segment
# that starts past seq 0 and names the snapshot there, as bpm tree append
# left a tree before it signed a head after each append and no segment.
# The node has no state of that tree: it leaves the tree it is on,
# fetches the segment and its snapshot and no sealed segment, applies
# the add of the snapshot and the delete of the segment, and records its
# join at the snapshot. The head signed after that segment then moves
# the node to its generation and applies nothing. The tree is the empty
# one t7120 follows, served as old-s5, a signed copy of s5, the segment
# after the seal of s4, and then as old-g5, the head g5 naming that
# copy.
# After t7124, on the tree it left the node on.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
SOURCE="$FIXTURES/segments-oci"
EVENTLOG=/var/lib/shirudo/eventlog
PINS=/run/shirudo/bpffs/upatches
WORK=$(mktemp -d)
SERVED="$WORK/registry"
TREE="$SERVED/shirudo/empty"
LOG="$WORK/requests.log"
SERVER_PID=

for fixture in "$SOURCE/port" "$SOURCE/shirudo/empty/manifests/s4" \
	"$SOURCE/shirudo/empty/manifests/s5" \
	"$SOURCE/shirudo/empty/manifests/old-s5" \
	"$SOURCE/shirudo/empty/manifests/old-g5" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-empty.img" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing tree fixture: $fixture"
done
[ "$(tree_state_field tree_id)" = shirudo-test-segments ] &&
	[ "$(tree_state_field last_seq)" = 6 ] ||
	test_skip_all "tree state is not where t7124 leaves it"
PORT=$(cat "$SOURCE/port")

cleanup()
{
	if [ -n "$SERVER_PID" ]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT

# The tree_leave and tree_op records of the eventlog from line $1 on.
events_from() {
	python3 - "$EVENTLOG" "$1" <<-'PY'
	import json, sys
	lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
	for line in lines[int(sys.argv[2]):]:
	    r = json.loads(line)
	    if r["type"] == "tree_op":
	        print(r["type"], r["tree"]["seq"])
	    elif r["type"] == "tree_leave":
	        print(r["type"], r["leave"]["tree_id"], r["leave"]["last_seq"])
	PY
}

# The manifest digest of the snapshot s5 names at seq 3 for "snapshot",
# and of s4, the sealed segment before s5, for "sealed".
segment_field()
{
	python3 - "$SOURCE/shirudo/empty" "$1" <<-'PY'
	import hashlib, json, pathlib, sys
	repo = pathlib.Path(sys.argv[1])
	layers = json.loads((repo / "manifests" / "s5").read_bytes())["layers"]
	blob = [l for l in layers if l["mediaType"] ==
	        "application/vnd.shirudo.upatch.tree.v1+json"][0]
	doc = json.loads((repo / "blobs" / blob["digest"]).read_bytes())
	base = doc["base"]
	sealed = (repo / "manifests" / "s4").read_bytes()
	sealed = "sha256:" + hashlib.sha256(sealed).hexdigest()
	assert base["seq"] == 3 and [op["seq"] for op in doc["operations"]] == [4]
	assert base["segment_manifest_digest"] == sealed, base
	print(base["snapshot"]["manifest_digest"] if sys.argv[2] == "snapshot"
	      else sealed)
	PY
}

requests_since()
{
	sed -n "$(($1 + 1)),\$p" "$LOG"
}

SNAPSHOT=$(segment_field snapshot) && SEALED=$(segment_field sealed) ||
	test_skip_all "s5 is not a segment after s4 that names its snapshot"
cp -R "$SOURCE" "$SERVED"
cp "$TREE/manifests/old-s5" "$TREE/manifests/empty"
python3 ./helper/test-oci-registry.py --root "$SERVED" --port "$PORT" \
	--log "$LOG" --ready-file "$WORK/ready" &
SERVER_PID=$!
for _ in 1 2 3 4 5; do
	[ -e "$WORK/ready" ] && break
	sleep 1
done
[ -e "$WORK/ready" ] || test_skip_all "the registry did not start"

test_expect_success 'a node joins through the snapshot of the segment at the reference and applies the segment' '
	before=$(wc -l <"$EVENTLOG") &&
	n=$(wc -l <"$LOG") &&
	tree_configure empty >/dev/null &&
	tree_sync "$WORK/joined.json" &&
	[ "$(tree_state_field tree_id)" = shirudo-test-empty ] &&
	[ "$(tree_state_field join_seq)" = 3 ] &&
	[ "$(tree_state_field last_seq)" = 4 ] &&
	[ "$(tree_state_field generation)" = 8 ] &&
	requests_since "$n" | grep -q "/manifests/$SNAPSHOT" &&
	! requests_since "$n" | grep -q "/manifests/$SEALED" &&
	events_from "$before" >"$WORK/events" &&
	cat >"$WORK/expected" <<-EOF &&
	tree_leave shirudo-test-segments 6
	tree_op 3
	tree_op 4
	EOF
	diff -u "$WORK/expected" "$WORK/events" >&2 &&
	[ -z "$(ls "$PINS")" ]
'

test_expect_success 'the head after that segment moves the node to it and applies nothing' '
	cp "$TREE/manifests/old-g5" "$TREE/manifests/empty" &&
	before=$(wc -l <"$EVENTLOG") &&
	tree_sync "$WORK/head.json" &&
	[ "$(report_field applied <"$WORK/head.json")" = 0 ] &&
	[ "$(tree_state_field generation)" = 9 ] &&
	[ "$(tree_state_field last_seq)" = 4 ] &&
	[ "$(tree_state_field join_seq)" = 3 ] &&
	[ "$(wc -l <"$EVENTLOG")" = "$before" ] &&
	"$SHIRUDO_BIN" status --json >"$WORK/status.json" &&
	[ "$(report_field status <"$WORK/status.json")" = ok ]
'

test_done

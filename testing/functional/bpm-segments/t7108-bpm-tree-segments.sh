#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7108 -- a node joins a tree that bpm tree append published with
# --segment-ops 2. Its heads name no snapshot: a node without a state
# walks back to the segment that names one, fetches that snapshot and
# records nothing on a dry run, and a snapshot the registry lost stops the
# sync with nothing recorded. The join itself goes through the head
# named-g5, which names the snapshot at its seq 5, as a publisher that gave
# every head one left the tree: the node fetches the head and the
# snapshot, no segment, applies the snapshot's operations that
# select it and records the join, so that its tree eventlog, register
# events, projection root and outcomes are those of the snapshot and the
# operations after it. A snapshot that is missing, not the one named or of
# another number of operations than the head says is refused with nothing
# recorded. A join killed in its snapshot sends a keepalive that has no
# window and reports no damaged record, goes on with the same snapshot
# after the tree has sealed again, walking back to a segment that starts
# before the join, and its keepalive window then holds the operations of
# the snapshot before the ones past the join, in the body a collector
# receives from status --otel too. A tree whose segments name no
# snapshot is joined by a walk, refused past its limit.
# From its join on the node walks back from each head through the open
# segment and the sealed ones and applies them oldest first. A node inside
# the open segment fetches the head and that segment only; a walk stopped
# between segments or with an operation pending resumes with a shorter one
# and applies nothing twice; a forked base, a forked prefix, a missing
# sealed segment, a broken link and a walk past either limit are refused
# before anything applies; init reads the state and walks nothing. bpm tree
# show --walk, which the bundle ran on the operator host when it published
# the tree, printed every segment oldest first, then the head. Its own VM:
# the node starts without a tree. The bundle lowers the limits to 4
# operations from a cursor past 0 and 6 from 0. g<k> is the head the k-th
# append left, of generation 2k, and s<k> the segment it names.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
SOURCE="$FIXTURES/segments-oci"
TREE_DIR=/var/lib/shirudo/bpm/upatch-tree
TREE_EVENTLOG=$TREE_DIR/tree-eventlog
PENDING=$TREE_DIR/pending.json
EVENTLOG=/var/lib/shirudo/eventlog
WORK=$(mktemp -d)
SERVED="$WORK/registry"
REPO="$SERVED/shirudo/segments"
LOG="$WORK/requests.log"
SERVER_PID=
HOLDER_PID=

for fixture in "$SOURCE/port" "$SOURCE/shirudo/segments/manifests/g28" \
	"$SOURCE/shirudo/segments/manifests/legacy-g9" \
	"$SOURCE/shirudo/segments/manifests/fork-base" \
	"$SOURCE/shirudo/segments/manifests/fork-prefix" \
	"$SOURCE/shirudo/segments/manifests/head-gap" \
	"$SOURCE/shirudo/segments/manifests/miscount-g5" \
	"$SOURCE/shirudo/segments/manifests/named-g5" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-segments.img" \
	"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-segments-otel.img" \
	./helper/otel-mock.py \
	"$FIXTURES/segments-show-walk.json" \
	./helper/test-oci-registry.py
do
	[ -s "$fixture" ] || test_skip_all "missing segment fixture: $fixture"
done
[ ! -e "$TREE_STATE_FILE" ] || test_skip_all "the node already follows a tree"
PORT=$(cat "$SOURCE/port")

release_tree_eventlog()
{
	[ -n "$HOLDER_PID" ] || return 0
	kill "$HOLDER_PID" 2>/dev/null || true
	wait "$HOLDER_PID" 2>/dev/null || true
	HOLDER_PID=
}

cleanup()
{
	release_tree_eventlog
	rm -f "$REPO"/manifests/*.hold
	[ -s "$WORK/sink.pid" ] && kill "$(cat "$WORK/sink.pid")" 2>/dev/null ||
		true
	if [ -n "$SERVER_PID" ]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT

# What the node should hold after the first $2 operations of the tree, as
# the snapshot it joined through and the operations after it give it, and
# the digest of a manifest.
cat >"$WORK/segments.py" <<\PY
import hashlib
import json
import pathlib
import sys

DOC = "application/vnd.shirudo.upatch.tree.v1+json"
TREE = pathlib.Path("/var/lib/shirudo/bpm/upatch-tree")
# The node joins through the head the fifth append left, named-g5 with
# the snapshot at seq 5.
JOIN_REF, JOIN = "named-g5", 5
repo = pathlib.Path(sys.argv[1])


def manifest(ref):
    return (repo / "manifests" / ref).read_bytes()


def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()


def document(ref):
    layers = json.loads(manifest(ref))["layers"]
    blob = [layer for layer in layers if layer["mediaType"] == DOC][0]
    return json.loads((repo / "blobs" / blob["digest"]).read_bytes())


def operations(n):
    ops = []
    for k in range(2, 29, 2):
        ops += document("s%d" % k)["operations"]
    assert [op["seq"] for op in ops] == list(range(1, 29)), ops
    return ops[:n]


def lines(path):
    return [json.loads(text)
            for text in path.read_text(encoding="utf-8").splitlines()]


def snapshot(ref):
    named = document(ref)["base"]["snapshot"]["manifest_digest"]
    layer = json.loads(manifest(named))["layers"][0]
    return named, json.loads((repo / "blobs" / layer["digest"]).read_bytes())


def agree(n):
    projection, history = bytes(32), bytes(32)
    log, outcomes, measured = [], [], []
    named, snap = snapshot(JOIN_REF)
    # The adds no delete took back: every one of other, and the last of
    # match when the snapshot follows it.
    assert [(op["seq"], op["op"]) for op in snap["operations"]] == [
        (2, "add"), (4, "add"), (5, "add")], snap
    for op in operations(JOIN):
        raw = bytes.fromhex(op["operation_digest"][len("sha256:"):])
        history = hashlib.sha256(b"shirudo-tree-history\0" + history +
                                 raw).digest()
    assert snap["seq"] == JOIN and snap["history_root"] == history.hex(), snap
    for op in snap["operations"] + operations(n)[JOIN:]:
        raw = bytes.fromhex(op["operation_digest"][len("sha256:"):])
        joined = op["seq"] > JOIN
        if joined and (JOIN, 4) not in [line[:2] for line in outcomes]:
            outcomes.append((JOIN, 4, projection.hex(), history.hex()))
        if joined:
            history = hashlib.sha256(b"shirudo-tree-history\0" + history +
                                     raw).digest()
        matched = op["selector"]["labels"]["env"] == ["tree-test"]
        if matched:
            projection = hashlib.sha256(projection + raw).digest()
            log.append((op["seq"], op["operation_digest"], projection.hex()))
            measured.append((op["seq"], op["operation_digest"]))
        # The line of an operation of the snapshot has no history root.
        outcomes.append((op["seq"], 1 if matched else 2, projection.hex(),
                         history.hex() if joined else None))
    got = [(l["seq"], l["digest"], l["projection_root"])
           for l in lines(TREE / "tree-eventlog")]
    assert got == log, ("tree-eventlog", got, log)
    got = [(l["seq"], l["outcome"], l["projection_root"],
            l.get("history_root")) for l in lines(TREE / "outcomes")]
    assert got == outcomes, ("outcomes", got, outcomes)
    got = [(r["tree"]["seq"], r["tree"]["operation_digest"])
           for r in lines(pathlib.Path("/var/lib/shirudo/eventlog"))
           if r.get("type") == "tree_op"]
    assert got == measured, ("tree_op records", got, measured)
    state = json.loads((TREE / "state.json").read_bytes())
    assert state["last_seq"] == n, state
    assert (state["join_seq"], state["join_cursor"]) == (JOIN, JOIN), state
    assert state["join_manifest_digest"] == named, state
    assert state["join_history_root"] == snap["history_root"], state
    assert state["projection_root"] == projection.hex(), state
    assert state["projection_root_tpm"] == projection.hex(), state


# bpm tree show --walk of the tag at g28: every segment as plain show
# prints it, oldest first, each naming the one before, then the head,
# which names the last.
def walked(path):
    expected = b""
    for ref in ["s%d" % k for k in range(2, 29, 2)] + ["g28"]:
        raw = manifest(ref)
        layers = json.loads(raw)["layers"]
        blob = [layer for layer in layers if layer["mediaType"] == DOC][0]
        expected += (b'{"schema":1,"manifest_digest":"' +
                     digest(raw).encode() +
                     b'","document":' +
                     (repo / "blobs" / blob["digest"]).read_bytes() + b"}\n")
    shown = path.read_bytes()
    assert shown == expected, ("bpm tree show --walk", shown)
    decoder, text, before = json.JSONDecoder(), shown.decode(), None
    for k in list(range(0, 28, 2)) + [28]:
        segment, end = decoder.raw_decode(text)
        text = text[end + 1:]
        base = segment["document"]["base"]
        assert base["seq"] == k, segment
        assert base.get("segment_manifest_digest") == before, segment
        before = segment["manifest_digest"]
    assert segment["document"]["operations"] == [], segment
    assert text == "", text


if sys.argv[2] == "digest":
    print(digest(manifest(sys.argv[3])))
elif sys.argv[2] == "snapshot":
    print(snapshot(sys.argv[3])[0])
elif sys.argv[2] == "artifact":
    print(operations(28)[int(sys.argv[3]) - 1]["artifact"]["manifest_digest"])
elif sys.argv[2] == "walked":
    walked(pathlib.Path(sys.argv[3]))
elif sys.argv[2] == "agree":
    agree(int(sys.argv[3]))
else:
    sys.exit("unknown command " + sys.argv[2])
PY

segments()
{
	python3 "$WORK/segments.py" "$REPO" "$@"
}

# The digest of the manifest the reference $1 names.
digest_of()
{
	segments digest "$1"
}

# The target follows the reference segments, which names the head $1.
serve()
{
	cp "$REPO/manifests/$1" "$REPO/manifests/segments"
}

sync_tree()
{
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync \
		--report "$WORK/$1.json" >/dev/null 2>"$WORK/$1.err"
}

# The requests the registry logged since it had $1 lines.
requests_since()
{
	sed -n "$(($1 + 1)),\$p" "$LOG"
}

# How many GETs of the manifest $2 the requests since line $1 hold.
manifest_gets()
{
	requests_since "$1" | grep -c "^GET	/v2/shirudo/segments/manifests/$2	" || :
}

state_is()
{
	[ "$(tree_state_field last_seq)" = "$1" ] &&
	[ "$(tree_state_field generation)" = "$2" ] &&
	[ "$(tree_state_field segment_base_seq)" = "$3" ] &&
	[ "$(tree_state_field head_seq)" = "$4" ]
}

hold_tree_eventlog()
{
	python3 -c '
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDONLY)
fcntl.flock(fd, fcntl.LOCK_EX)
open(sys.argv[2], "w").close()
time.sleep(600)
' "$TREE_EVENTLOG" "$WORK/held" &
	HOLDER_PID=$!
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		[ -e "$WORK/held" ] && return 0
		sleep 1
	done
	return 1
}

tree_op_measured()
{
	python3 - "$EVENTLOG" "$1" <<'PY'
import json
import sys
import time

seq = int(sys.argv[2])
for _ in range(600):
    with open(sys.argv[1], encoding="utf-8") as stream:
        for text in stream:
            try:
                record = json.loads(text)
            except ValueError:
                continue
            if record.get("type") == "tree_op" and \
               record.get("tree", {}).get("seq") == seq:
                sys.exit(0)
    time.sleep(0.1)
sys.exit(1)
PY
}

# Wait until the registry holds the request the file $1 marks.
request_held()
{
	for _ in $(seq 100); do
		[ -e "$1" ] && return 0
		sleep 0.1
	done
	return 1
}

cp -R "$SOURCE" "$SERVED"
python3 ./helper/test-oci-registry.py --root "$SERVED" --port "$PORT" \
	--log "$LOG" --ready-file "$WORK/ready" &
SERVER_PID=$!
for _ in 1 2 3 4 5; do
	[ -e "$WORK/ready" ] && break
	sleep 1
done
[ -e "$WORK/ready" ] || test_skip_all "the segment registry did not start"
"$SHIRUDO_BIN" image update "$SHIRUDO_TEST_KEY_FIXTURES/config-tree-segments" \
	>/dev/null || test_skip_all "cannot activate config-tree-segments"
G2=$(digest_of s2) && G4=$(digest_of s4) && G6=$(digest_of s6) &&
G8=$(digest_of s8) && G10=$(digest_of s10) && G12=$(digest_of s12) &&
G14=$(digest_of s14) && G18=$(digest_of s18) && G22=$(digest_of s22) &&
L4=$(digest_of legacy-g4) && L6=$(digest_of legacy-g6) &&
S4=$(segments snapshot s5) && G5=$(digest_of s5) &&
S5=$(segments snapshot named-g5) && S8=$(segments snapshot named-g8) &&
A4=$(segments artifact 4) ||
	test_skip_all "cannot read the segment fixtures"

no_tree_records()
{
	[ ! -e "$TREE_STATE_FILE" ] && [ ! -e "$TREE_EVENTLOG" ] &&
	[ ! -e "$TREE_DIR/outcomes" ]
}

# No segment of legacy-g9 names a snapshot: the node fetches each back to
# seq 0 looking for one, then refuses the walk from there.
test_expect_success 'a node joining a tree without snapshots looks back for one, then refuses a walk past its limit' '
	serve legacy-g9 &&
	n=$(wc -l <"$LOG") &&
	! sync_tree join-limit &&
	grep -q "bpm tree sync: segment_walk failed: Argument list too long" "$WORK/join-limit.err" &&
	for g in "$G2" "$L4" "$L6" "$(digest_of legacy-g8)"; do
		[ "$(manifest_gets "$n" "$g")" = 1 ] || exit 1
	done &&
	no_tree_records
'

test_expect_success 'a dry run of a join without snapshots walks back past the running limit through four segments' '
	serve legacy-g8 &&
	n=$(wc -l <"$LOG") &&
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync --dry-run \
		--report "$WORK/legacy.json" >/dev/null &&
	[ "$(report_field selected <"$WORK/legacy.json")" = 5 ] &&
	[ "$(report_field skipped <"$WORK/legacy.json")" = 3 ] &&
	[ "$(report_field applied <"$WORK/legacy.json")" = 0 ] &&
	[ "$(report_field last_seq <"$WORK/legacy.json")" = 0 ] &&
	[ "$(manifest_gets "$n" "$G2")" = 2 ] &&
	[ "$(manifest_gets "$n" "$L4")" = 2 ] &&
	[ "$(manifest_gets "$n" "$L6")" = 2 ] &&
	no_tree_records
'

# The head g5 names no snapshot. Its segment s5 starts at seq 4 and names
# the snapshot there, so a node without a state joins at seq 4: it
# fetches s5 to find that snapshot and again to apply seq 5.
test_expect_success 'a dry run of a join from a head without a snapshot fetches its segment and the snapshot at seq 4' '
	serve g5 &&
	n=$(wc -l <"$LOG") &&
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync --dry-run \
		--report "$WORK/dry-segment.json" >/dev/null &&
	[ "$(report_field last_seq <"$WORK/dry-segment.json")" = 0 ] &&
	[ "$(manifest_gets "$n" segments)" = 1 ] &&
	[ "$(manifest_gets "$n" "$G5")" = 2 ] &&
	[ "$(manifest_gets "$n" "$S4")" = 1 ] &&
	[ "$(manifest_gets "$n" "$S5")" = 0 ] &&
	no_tree_records
'

test_expect_success 'a join refuses the snapshot of a segment the registry lost and takes no other' '
	mv "$REPO/manifests/$S4" "$WORK/snapshot-4" &&
	! sync_tree segment-lost &&
	mv "$WORK/snapshot-4" "$REPO/manifests/$S4" &&
	grep -q "bpm tree sync: snapshot_fetch failed: No such file or directory\$" "$WORK/segment-lost.err" &&
	grep -q "^bpm tree sync: the snapshot $S4 of tree shirudo-test-segments at seq 4 cannot be fetched or is not the one its publication names\$" \
		"$WORK/segment-lost.err" &&
	grep -q "^bpm tree sync: the node joins through no other snapshot; the next sync fetches this one again\$" \
		"$WORK/segment-lost.err" &&
	no_tree_records
'

test_expect_success 'a join refuses a snapshot the registry lost with nothing recorded' '
	serve named-g5 &&
	mv "$REPO/manifests/$S5" "$WORK/snapshot" &&
	! sync_tree snapshot-lost &&
	grep -q "bpm tree sync: snapshot_fetch failed: No such file or directory\$" "$WORK/snapshot-lost.err" &&
	no_tree_records
'

test_expect_success 'a join refuses a snapshot that is not the one its head names' '
	cp "$REPO/manifests/$S8" "$REPO/manifests/$S5" &&
	! sync_tree snapshot-other &&
	mv "$WORK/snapshot" "$REPO/manifests/$S5" &&
	grep -q "bpm tree sync: snapshot_fetch failed: Key was rejected by service\$" "$WORK/snapshot-other.err" &&
	grep -q "^bpm tree sync: the snapshot $S5 of tree shirudo-test-segments at seq 5 cannot be fetched or is not the one its publication names\$" \
		"$WORK/snapshot-other.err" &&
	no_tree_records
'

test_expect_success 'a join refuses a snapshot that holds another number of operations than its head says' '
	serve miscount-g5 &&
	! sync_tree snapshot-count &&
	serve named-g5 &&
	grep -q "bpm tree sync: snapshot_fetch failed: Key was rejected by service\$" "$WORK/snapshot-count.err" &&
	grep -q "^bpm tree sync: the snapshot $S5 of tree shirudo-test-segments at seq 5 cannot be fetched or is not the one its publication names\$" \
		"$WORK/snapshot-count.err" &&
	no_tree_records
'

test_expect_success 'a dry run of a join fetches the head and its snapshot and records nothing' '
	n=$(wc -l <"$LOG") &&
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync --dry-run \
		--report "$WORK/dry-join.json" >/dev/null &&
	[ "$(report_field selected <"$WORK/dry-join.json")" = 1 ] &&
	[ "$(report_field skipped <"$WORK/dry-join.json")" = 2 ] &&
	[ "$(report_field applied <"$WORK/dry-join.json")" = 0 ] &&
	[ "$(report_field last_seq <"$WORK/dry-join.json")" = 0 ] &&
	[ "$(manifest_gets "$n" segments)" = 1 ] &&
	[ "$(manifest_gets "$n" "$S5")" = 1 ] &&
	[ "$(requests_since "$n" | grep -c "/manifests/sha256:")" = 1 ] &&
	no_tree_records
'

# The body in $1 has the window of the outcomes record over the last 7
# operations the node has to process up to the head, those of its
# snapshot first and then every seq past its join, and starts after $2.
window_from()
{
	python3 - "$1" "$2" "$TREE_STATE_FILE" "$TREE_DIR/outcomes" <<'PY'
import base64
import json
import pathlib
import sys

WINDOW = 7
body = json.loads(pathlib.Path(sys.argv[1]).read_bytes())
state = json.loads(pathlib.Path(sys.argv[3]).read_bytes())
lines = [json.loads(text) for text in
         pathlib.Path(sys.argv[4]).read_text(encoding="utf-8").splitlines()]
snapshot = [line for line in lines if "history_root" not in line]
history = {line["seq"]: line for line in lines if "history_root" in line}
join, head, last = state["join_seq"], state["head_seq"], state["last_seq"]
entries = [(line["seq"], line["outcome"], line["projection_root"])
           for line in snapshot]
entries += [(seq, history[seq]["outcome"] if seq <= last else 0,
             history[seq]["projection_root"] if seq <= last else None)
            for seq in range(join + 1, head + 1)]
first = max(0, len(entries) - WINDOW)
base, root = 0, "00" * 32
if first:
    base, _, root = entries[first - 1]
if base != int(sys.argv[2]):
    sys.exit(f"the records give a window from {base}, not {sys.argv[2]}")
if (body["base_seq"], body["base_root"]) != (base, root):
    sys.exit(f"the window starts at {body['base_seq']} {body['base_root']}, "
             f"not {base} {root}")
codes = [code for _, code, _ in entries[first:]]
raw = bytearray((len(codes) + 3) // 4)
for i, code in enumerate(codes):
    raw[i // 4] |= code << (6 - 2 * (i % 4))
if body["mask"] != base64.b64encode(bytes(raw)).decode():
    sys.exit(f"the mask is {body['mask']}, not that of {codes}")
PY
}

# Stop the join where it pulls the artifact of the one operation of the
# snapshot that selects this node, as the bodies run in a subshell.
printf '1\n' >"$REPO/manifests/$A4.hold"
JOINING=no
BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync \
	--report "$WORK/joining.json" >/dev/null 2>&1 &
SYNC_PID=$!
request_held "$REPO/manifests/$A4.held" && JOINING=yes
kill -9 "$SYNC_PID" 2>/dev/null || true
wait "$SYNC_PID" 2>/dev/null || true
rm -f "$REPO/manifests/$A4.hold"

# The operation at seq 2 does not select this node, so the join passed
# it over before it stopped: its line is in outcomes, past the cursor.
test_expect_success 'a join killed in its snapshot leaves the snapshot named and no operation committed' '
	[ "$JOINING" = yes ] &&
	[ ! -e "$WORK/joining.json" ] &&
	[ -e "$PENDING" ] &&
	state_is 0 9 5 5 &&
	[ "$(tree_state_field join_seq)" = 5 ] &&
	[ "$(tree_state_field join_cursor)" = 0 ] &&
	[ "$(tree_state_field join_manifest_digest)" = "$S5" ] &&
	[ ! -e "$TREE_EVENTLOG" ] &&
	python3 - "$TREE_DIR/outcomes" <<-\PY
	import json, pathlib, sys
	got = [json.loads(text) for text in
	       pathlib.Path(sys.argv[1]).read_text().splitlines()]
	assert got == [{"schema": 1, "seq": 2, "outcome": 2,
	                "projection_root": "0" * 64}], got
	PY
'

test_expect_success 'the keepalive of a node in that join has no window and reports no damaged record' '
	"$SHIRUDO_BIN" status --keepalive >"$WORK/joining-body.json" &&
	python3 - "$WORK/joining-body.json" <<-\PY
	import json, pathlib, sys
	body = json.loads(pathlib.Path(sys.argv[1]).read_bytes())
	assert body["join_seq"] == 5 and body["base_seq"] == 5, body
	assert body["last_seq"] == 0, body
	assert body["base_root"] is None and body["mask"] is None, body
	assert body["projection_root"] == "0" * 64, body
	# Bit 2 is tree_log_mismatch, bit 4 the operation the kill left.
	assert body["flags"] & 4 == 0 and body["flags"] & 16, body
	PY
'

# The segment s6 starts at seq 4, before the join at 5, so the node holds
# no history root at its base and the prefix check alone holds it.
test_expect_success 'the next sync goes on with that snapshot after the tree sealed again, then walks back before the join' '
	serve g8 &&
	n=$(wc -l <"$LOG") &&
	sync_tree join &&
	[ "$(report_field selected <"$WORK/join.json")" = 3 ] &&
	[ "$(report_field skipped <"$WORK/join.json")" = 3 ] &&
	[ "$(report_field applied <"$WORK/join.json")" = 3 ] &&
	[ "$(report_field last_seq <"$WORK/join.json")" = 8 ] &&
	[ "$(manifest_gets "$n" "$S5")" = 1 ] &&
	[ "$(manifest_gets "$n" "$S8")" = 0 ] &&
	[ "$(manifest_gets "$n" "$G2")" = 0 ] &&
	[ "$(manifest_gets "$n" "$G4")" = 0 ] &&
	[ "$(manifest_gets "$n" "$G6")" = 2 ] &&
	[ "$(manifest_gets "$n" "$G8")" = 2 ] &&
	[ ! -e "$PENDING" ] &&
	state_is 8 16 8 8 &&
	segments agree 8 &&
	"$SHIRUDO_BIN" status --json | python3 -c "
import json, sys
assert json.load(sys.stdin)[\"tpm\"][\"chain_matches_eventlog\"] is True
"
'

# The window of 7 operations, as the bundle has it, holds the three
# operations of the snapshot and the three past the join.
test_expect_success 'the keepalive window of the joined node holds the operations of its snapshot, and the body names the join' '
	"$SHIRUDO_BIN" status --keepalive >"$WORK/joined-body.json" &&
	window_from "$WORK/joined-body.json" 0 &&
	python3 - "$WORK/joined-body.json" <<-\PY
	import json, pathlib, sys
	body = json.loads(pathlib.Path(sys.argv[1]).read_bytes())
	assert body["join_seq"] == 5 and body["base_root"] == "0" * 64, body
	# Outcomes 2, 1 and 2 of seq 2, 4 and 5 of the snapshot, then 1, 1
	# and 2 of seq 6 to 8, two bits each from the highest.
	assert body["last_seq"] == 8 and body["mask"] == "mWA=", body
	PY
'

test_expect_success 'a collector receives that body, join_seq between mask and set_sha256' '
	"$SHIRUDO_BIN" image update \
		"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-segments-otel" >/dev/null &&
	keepalive_to_sink "$WORK" sent &&
	"$SHIRUDO_BIN" image update \
		"$SHIRUDO_TEST_KEY_FIXTURES/config-tree-segments" >/dev/null &&
	python3 - "$WORK/sent.json" "$WORK/sent.meta" "$WORK/joined-body.json" <<-\PY
	import json, pathlib, sys
	sent, meta, body = (json.loads(pathlib.Path(p).read_bytes())
	                    for p in sys.argv[1:4])
	assert meta["attempts"] == 1 and meta["path"] == "/v1/logs", meta
	record = sent["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
	pairs = json.loads(record["body"]["stringValue"], object_pairs_hook=list)
	keys = [k for k, _ in pairs]
	at = keys.index("join_seq")
	assert keys[at - 1:at + 2] == ["mask", "join_seq", "set_sha256"], keys
	got = dict(pairs)
	assert got["join_seq"] == 5, got
	# The same tree record as status --keepalive printed, under another
	# config image.
	for key in ("tree_id", "generation", "base_seq", "last_seq",
	            "base_root", "projection_root", "mask", "join_seq"):
	    assert got[key] == body[key], (key, got[key], body[key])
	assert got["config_root"] != body["config_root"], got
	PY
'

test_expect_success 'a node inside the open segment fetches the head and that segment only' '
	serve g9 &&
	sync_tree current-start &&
	state_is 9 18 9 9 &&
	serve g10 &&
	n=$(wc -l <"$LOG") &&
	sync_tree current &&
	[ "$(report_field applied <"$WORK/current.json")" = 1 ] &&
	[ "$(manifest_gets "$n" segments)" = 1 ] &&
	[ "$(manifest_gets "$n" "$G10")" = 2 ] &&
	[ "$(requests_since "$n" | grep -c "/manifests/sha256:")" = 2 ] &&
	state_is 10 20 10 10 &&
	segments agree 10
'

# With 8 operations to hold, the window leaves out the first of the
# snapshot, at seq 2, which did not select this node.
test_expect_success 'the window slides out of the snapshot one operation at a time, its base an operation of the snapshot' '
	"$SHIRUDO_BIN" status --keepalive >"$WORK/at-10-body.json" &&
	window_from "$WORK/at-10-body.json" 2 &&
	[ "$(report_field base_root <"$WORK/at-10-body.json")" = \
		0000000000000000000000000000000000000000000000000000000000000000 ]
'

# A test body runs in a subshell, which could not hand a holder process to
# the cleanup: stop each sync here and let the bodies look at what is left.
# A walk counts from the head, so each head served is at most 4 operations,
# the running limit, past the node.
serve g14
printf '2\n' >"$REPO/manifests/$G14.hold"
BETWEEN=no
BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync \
	--report "$WORK/between.json" >/dev/null 2>&1 &
SYNC_PID=$!
request_held "$REPO/manifests/$G14.held" && BETWEEN=yes
kill -9 "$SYNC_PID" 2>/dev/null || true
wait "$SYNC_PID" 2>/dev/null || true
rm -f "$REPO/manifests/$G14.hold"

test_expect_success 'a walk stopped between two segments leaves the first applied and recorded' '
	[ "$BETWEEN" = yes ] &&
	[ ! -e "$WORK/between.json" ] &&
	[ ! -e "$PENDING" ] &&
	state_is 12 23 10 12 &&
	segments agree 12
'

test_expect_success 'the base of a window that starts right past the snapshot is the last operation of the snapshot' '
	"$SHIRUDO_BIN" status --keepalive >"$WORK/at-12-body.json" &&
	window_from "$WORK/at-12-body.json" 5
'

test_expect_success 'the next sync walks back only to the segment not applied' '
	n=$(wc -l <"$LOG") &&
	sync_tree resumed &&
	[ "$(manifest_gets "$n" "$G12")" = 0 ] &&
	[ "$(manifest_gets "$n" "$G14")" = 2 ] &&
	[ "$(report_field applied <"$WORK/resumed.json")" = 1 ] &&
	state_is 14 28 14 14 &&
	segments agree 14
'

test_expect_success 'a sync to the next head fetches the open segment it names, nothing older' '
	serve g16 &&
	n=$(wc -l <"$LOG") &&
	sync_tree at-16 &&
	[ "$(manifest_gets "$n" "$G14")" = 0 ] &&
	[ "$(report_field applied <"$WORK/at-16.json")" = 2 ] &&
	state_is 16 32 16 16 &&
	segments agree 16
'

serve g20
PENDED=no
if hold_tree_eventlog; then
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync \
		--report "$WORK/pended.json" >/dev/null 2>&1 &
	SYNC_PID=$!
	tree_op_measured 18 && PENDED=yes
	kill -9 "$SYNC_PID" 2>/dev/null || true
	wait "$SYNC_PID" 2>/dev/null || true
fi
release_tree_eventlog

test_expect_success 'a walk stopped with an operation pending leaves its segment recorded' '
	[ "$PENDED" = yes ] &&
	[ ! -e "$WORK/pended.json" ] &&
	[ -e "$PENDING" ] &&
	state_is 16 35 16 18
'

test_expect_success 'the next sync completes it from the oldest segment of its walk, once' '
	n=$(wc -l <"$LOG") &&
	sync_tree completed &&
	[ "$(manifest_gets "$n" "$G18")" = 2 ] &&
	[ ! -e "$PENDING" ] &&
	[ "$(report_field last_seq <"$WORK/completed.json")" = 20 ] &&
	state_is 20 40 20 20 &&
	segments agree 20
'

test_expect_success 'a predecessor that does not start from the node history is refused on the base check' '
	serve fork-base &&
	! sync_tree fork-base &&
	grep -q "bpm tree sync: history_base failed: Key was rejected by service" "$WORK/fork-base.err" &&
	state_is 20 40 20 20 &&
	segments agree 20
'

test_expect_success 'a segment whose operations before the cursor differ is refused on the prefix check' '
	serve fork-prefix &&
	! sync_tree fork-prefix &&
	grep -q "bpm tree sync: history_prefix failed: Key was rejected by service" "$WORK/fork-prefix.err" &&
	state_is 20 40 20 20 &&
	segments agree 20
'

test_expect_success 'a sealed segment the registry lost refuses the sync with nothing applied' '
	serve g24 &&
	mv "$REPO/manifests/$G22" "$WORK/sealed" &&
	n=$(wc -l <"$LOG") &&
	! sync_tree lost &&
	mv "$WORK/sealed" "$REPO/manifests/$G22" &&
	grep -q "bpm tree sync: segment_fetch failed: No such file or directory" "$WORK/lost.err" &&
	requests_since "$n" |
		grep -q "^GET	/v2/shirudo/segments/manifests/$G22	404$" &&
	state_is 20 40 20 20 &&
	segments agree 20
'

test_expect_success 'a predecessor that ends before the base of its successor is refused' '
	serve head-gap &&
	! sync_tree head-gap &&
	grep -q "bpm tree sync: segment_chain failed: Numerical result out of range" "$WORK/head-gap.err" &&
	state_is 20 40 20 20
'

test_expect_success 'a running node refuses a walk past its limit before anything applies' '
	serve g28 &&
	n=$(wc -l <"$LOG") &&
	! sync_tree walk-limit &&
	grep -q "bpm tree sync: segment_walk failed: Argument list too long" "$WORK/walk-limit.err" &&
	! requests_since "$n" | grep -q "/manifests/sha256:" &&
	state_is 20 40 20 20 &&
	segments agree 20
'

test_expect_success 'a dry run walks and checks every segment and records nothing' '
	serve g24 &&
	BPM_OCI_SCHEME=http "$SHIRUDO_BIN" bpm tree sync --dry-run \
		--report "$WORK/dry.json" >/dev/null &&
	[ "$(report_field selected <"$WORK/dry.json")" = 3 ] &&
	[ "$(report_field skipped <"$WORK/dry.json")" = 1 ] &&
	[ "$(report_field applied <"$WORK/dry.json")" = 0 ] &&
	[ "$(report_field last_seq <"$WORK/dry.json")" = 20 ] &&
	state_is 20 40 20 20 &&
	segments agree 20
'

test_expect_success 'the node catches up with the segments the registry serves again' '
	sync_tree caught-up &&
	[ "$(report_field applied <"$WORK/caught-up.json")" = 3 ] &&
	state_is 24 48 24 24 &&
	segments agree 24
'

test_expect_success 'init mid-tree walks nothing and takes the projection root one publication gives' '
	n=$(wc -l <"$LOG") &&
	lines=$(wc -l <"$EVENTLOG") &&
	"$SHIRUDO_BIN" init >/dev/null &&
	[ "$(wc -l <"$LOG")" = "$n" ] &&
	[ "$(wc -l <"$EVENTLOG")" = "$lines" ] &&
	segments agree 24
'

test_expect_success 'bpm tree show --walk printed every segment, oldest first, then the head' '
	segments walked "$FIXTURES/segments-show-walk.json"
'

test_done

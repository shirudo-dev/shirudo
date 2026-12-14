#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3130 -- a uprobe and a uretprobe program whose sections name no binary
# go into the file the plan of their attach script names, by its build ID,
# at the offset and with the cookie of each link. A load pins a link for
# each, `upatch get` and `upatch plan` show them, and a run of the file
# runs both programs. A copy that takes the place of the file gets its own
# links at the next reconcile pass, which records nothing, and the file it
# replaced keeps its own. A file of another build is left alone, and a
# load without the file gives a upatch that waits for it. A link that does
# not ask to be skipped waits as well once loaded, and a load fails while
# it has no file of its build. A link whose expected bytes the file does
# not hold fails the load, or is left out of it when the link asks to be
# skipped; a pass goes on past such a link, and the eventlog has one
# link_refused record of it a boot, with the build ID and the offset. A
# file on overlayfs refuses its links the same way, as the first write
# would take it out of its probes, and a pass puts them into the file of
# the layer.
# `status` lists under BinariesCovered each file that lacks a link of its
# build, holds a build the plan has no link for or refuses a link,
# whatever the link asks, and no path without a file. A pass removes a
# link its plan stops naming, which `status` counts under PlansApplied,
# and an unload removes them all. The script is
# testing/fixtures/uprobe-plan.lua, and the file a copy of the uprobe
# target of t3107.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-uprobe-plan
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
BUILD="$FIXTURES/shirudo-test-uprobe-target"
PIN=/run/shirudo/bpffs/upatches/$NAME
EVENTLOG=/var/lib/shirudo/eventlog
DIR=/tmp/shirudo-uprobe-plan
WORK=

unload() {
	"$SHIRUDO_BIN" upatch unload "$UNLOAD"
}

restore() {
	if [ -e "$PIN" ]; then
		unload >/dev/null 2>&1 || true
	fi
	rm -rf "$DIR" || true
	[ -z "$WORK" ] || rm -rf "$WORK" || true
}
trap restore EXIT
trap 'exit 1' HUP INT TERM

[ -s "$LOAD" ] || test_skip_all "missing uprobe-plan fixture"
[ -s "$UNLOAD" ] || test_skip_all "missing uprobe-plan unload fixture"
[ -s "$BUILD" ] || test_skip_all "missing uprobe target fixture"
command -v python3 >/dev/null 2>&1 || test_skip_all "python3 unavailable"
command -v unshare >/dev/null 2>&1 || test_skip_all "unshare unavailable"

WORK=$(mktemp -d)

load() {
	"$SHIRUDO_BIN" upatch load "$LOAD" "$@"
}

reconcile() {
	"$SHIRUDO_BIN" upatch reconcile
}

# place <name> [<file>]: a new inode at DIR/<name>, a copy of the build
# the plan names or of <file>.
place() {
	cp "${2:-$BUILD}" "$DIR/$1.new" &&
	chmod 0755 "$DIR/$1.new" &&
	mv "$DIR/$1.new" "$DIR/$1"
}

# overlaid <command>...: the command in a mount namespace where DIR is
# an overlay over itself, so that every file of the plan is one of an
# overlayfs.
overlaid() {
	rm -rf "$WORK/up" "$WORK/work" &&
	mkdir "$WORK/up" "$WORK/work" &&
	unshare -m sh -c "mount --make-rprivate / &&
		mount -t overlay overlay \
			-o lowerdir=$DIR,upperdir=$WORK/up,workdir=$WORK/work $DIR &&
		exec \"\$@\"" sh "$@"
}

nr_link_pins() {
	find "$PIN" -maxdepth 1 -name 'uprobe_link_*' | wc -l
}

load_category() {
	load --report=- 2>/dev/null | report_field category
}

# The link_refused records of the upatch with the category $1: one a boot,
# whichever load or pass met the refusal first.
refusals() {
	grep "\"type\":\"link_refused\"" "$EVENTLOG" |
		grep "\"name\":\"$NAME\"" | grep -c "\"category\":\"$1\""
}

MISMATCH="its file does not hold what the link expects at its offset"
OVERLAY="its file is on overlayfs"

# file_links [overlaid]: the links into files `upatch get` shows, a line
# for each: program, file under DIR, state, cookie and reason, None for
# what a link lacks.
file_links() {
	"$@" "$SHIRUDO_BIN" upatch get "$NAME" --json | python3 -c '
import json, os, sys
upatch = json.load(sys.stdin)["upatch"]
assert upatch["links"] == [], upatch["links"]
for link in upatch["uprobe_links"]:
    assert len(link["build_id"]) == 40, link
    assert link["offset"] > 0, link
    print(link["program"], os.path.relpath(link["file"], sys.argv[1]),
          link["state"], link["cookie"], link["reason"])
' "$DIR"
}

# hits: the calls on_call counted, the cookie of the last one and the
# returns on_ret counted.
hits() {
	"$SHIRUDO_BIN" upatch get "$NAME" --json | python3 -c '
import json, sys
maps = json.load(sys.stdin)["upatch"]["maps"]
entries = next(m for m in maps if m["name"] == "hits")["entries"]
print(*(int(entry["value"], 0) for entry in entries))
'
}

location() {
	"$SHIRUDO_BIN" upatch get "$NAME" --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["upatch"]["location"])
'
}

plans_applied() {
	"$SHIRUDO_BIN" status | grep "PlansApplied"
}

# runs_without <file> <why>: status lists DIR/<file> as running without
# the upatch, and the node as degraded for it.
runs_without() {
	"$SHIRUDO_BIN" status |
		grep -q "BinariesCovered *WARN .*$NAME on $DIR/$1 ($2)" &&
	"$SHIRUDO_BIN" status --json | grep -q "\"status\": *\"degraded\""
}

all_covered() {
	"$SHIRUDO_BIN" status | grep -q "BinariesCovered *OK" &&
	plans_applied | grep -q "PlansApplied *OK"
}

NOT_ATTACHED="a link of its plan is not attached"
NOT_COVERED="a build its plan does not cover"

fresh() {
	if [ -e "$PIN" ]; then
		unload >/dev/null 2>&1 || true
	fi
	rm -rf "$DIR"
	mkdir -p "$DIR"
}

test_plan_success() {
	fresh
	test_expect_success "$@"
	fresh
}

test_plan_success 'a load puts both programs into the file its plan names' '
	place target &&
	load &&
	[ -e "$PIN/uprobe_prog_0" ] && [ -e "$PIN/uprobe_prog_1" ] &&
	[ ! -e "$PIN/link" ] && [ ! -e "$PIN/link_0" ] &&
	[ "$(nr_link_pins)" = 2 ] &&
	[ "$(location)" = "uprobe (2 links)" ] &&
	[ "$(file_links)" = "on_call target attached 42 None
on_ret target attached 0 None" ] &&
	"$SHIRUDO_BIN" upatch plan "$NAME" >"$WORK/plan" &&
	grep -q "^Uprobe links (2):" "$WORK/plan" &&
	all_covered &&
	"$SHIRUDO_BIN" status --check
'

test_plan_success 'a run of the file runs both programs, the first with its cookie' '
	place target &&
	load &&
	[ "$(hits)" = "0 0 0" ] &&
	"$DIR/target" &&
	[ "$(hits)" = "1 42 1" ] &&
	"$DIR/target" &&
	[ "$(hits)" = "2 42 2" ]
'

test_plan_success 'a pass gives a copy at the path its links, and the file it replaced keeps its own' '
	place target &&
	load &&
	ln "$DIR/target" "$DIR/replaced" &&
	place target &&
	runs_without target "$NOT_ATTACHED" &&
	plans_applied | grep -q "PlansApplied *OK" &&
	[ "$(file_links)" = "on_call target pending 42 not attached
on_ret target pending 0 not attached" ] &&
	"$DIR/target" &&
	[ "$(hits)" = "0 0 0" ] &&
	before=$(wc -l <"$EVENTLOG") &&
	reconcile &&
	[ "$(wc -l <"$EVENTLOG")" = "$before" ] &&
	[ "$(nr_link_pins)" = 4 ] &&
	[ "$(location)" = "uprobe (4 links)" ] &&
	all_covered &&
	"$DIR/target" &&
	[ "$(hits)" = "1 42 1" ] &&
	"$DIR/replaced" &&
	[ "$(hits)" = "2 42 2" ] &&
	reconcile &&
	[ "$(nr_link_pins)" = 4 ]
'

test_plan_success 'a file of another build at the path is left alone and listed' '
	place target &&
	load &&
	place target /bin/true &&
	runs_without target "$NOT_COVERED" &&
	plans_applied | grep -q "PlansApplied *OK" &&
	[ "$(file_links)" = "on_call target attached 42 None
on_ret target attached 0 None" ] &&
	reconcile &&
	[ "$(nr_link_pins)" = 2 ] &&
	"$DIR/target" &&
	[ "$(hits)" = "0 0 0" ]
'

test_plan_success 'a load without a file of the build gives a upatch that waits for it' '
	load &&
	[ "$(nr_link_pins)" = 0 ] &&
	[ "$(location)" = "uprobe (waiting for a file)" ] &&
	[ "$(file_links)" = "on_call target skipped 42 its file is absent
on_ret target skipped 0 its file is absent" ] &&
	all_covered &&
	place target /bin/true &&
	[ "$(file_links)" = "on_call target skipped 42 its file is of another build
on_ret target skipped 0 its file is of another build" ] &&
	runs_without target "$NOT_COVERED" &&
	place target &&
	runs_without target "$NOT_ATTACHED" &&
	reconcile &&
	all_covered &&
	[ "$(nr_link_pins)" = 2 ] &&
	"$DIR/target" &&
	[ "$(hits)" = "1 42 1" ]
'

test_plan_success 'a link that does not ask to be skipped waits for its file, which status lists once there' '
	place target &&
	load &&
	place strict &&
	all_covered &&
	reconcile &&
	[ "$(nr_link_pins)" = 2 ] &&
	[ "$(file_links)" = "on_call target attached 42 None
on_call wanted pending 43 its file is absent
on_ret target attached 0 None" ] &&
	place wanted &&
	runs_without wanted "$NOT_ATTACHED" &&
	reconcile &&
	[ "$(nr_link_pins)" = 3 ] &&
	all_covered &&
	"$DIR/wanted" &&
	[ "$(hits)" = "1 43 0" ]
'

test_plan_success 'a pass removes a link its plan no longer names' '
	place target && place strict && place wanted &&
	load &&
	[ "$(nr_link_pins)" = 3 ] &&
	rm "$DIR/strict" &&
	plans_applied |
		grep -q "PlansApplied *WARN .*$NAME (1 uprobe link is not in its plan)" &&
	reconcile &&
	[ "$(nr_link_pins)" = 2 ] &&
	plans_applied | grep -q "PlansApplied *OK" &&
	"$DIR/wanted" &&
	[ "$(hits)" = "0 0 0" ]
'

test_plan_success 'a load fails while a link that does not ask to be skipped has no file of its build' '
	place target && place strict &&
	[ "$(load_category)" = attach_target_missing ] &&
	[ ! -e "$PIN" ] &&
	place wanted /bin/true &&
	[ "$(load_category)" = binary_mismatch ] &&
	[ ! -e "$PIN" ]
'

test_plan_success 'a load fails on a link whose expected bytes the file does not hold, and records it' '
	place target && place mismatch &&
	[ "$(load_category)" = uprobe_site_mismatch ] &&
	[ ! -e "$PIN" ] &&
	[ "$(refusals uprobe_site_mismatch)" = 1 ] &&
	grep "\"type\":\"link_refused\"" "$EVENTLOG" | grep "\"name\":\"$NAME\"" |
		grep -q "\"link\":{\"program\":\"on_call\",\"build_id\":\"[0-9a-f]\{40\}\",\"offset\":[0-9]*,\"category\":\"uprobe_site_mismatch\"}" &&
	"$SHIRUDO_BIN" status --include-eventlog |
		grep -q "link_refused  *$NAME " &&
	"$SHIRUDO_BIN" status --json --include-eventlog |
		grep -q "\"link\":{\"program\":\"on_call\",\"build_id\":\"[0-9a-f]\{40\}\",\"offset\":[0-9]*,\"category\":\"uprobe_site_mismatch\"}"
'

test_plan_success 'a link that asks to be skipped is left out of a file without its expected bytes, which status lists' '
	place target && place mismatch && place lenient &&
	load &&
	[ "$(nr_link_pins)" = 2 ] &&
	[ "$(file_links)" = "on_call mismatch skipped 0 $MISMATCH
on_call target attached 42 None
on_ret target attached 0 None" ] &&
	runs_without mismatch "refuses a link of its plan" &&
	plans_applied | grep -q "PlansApplied *OK" &&
	"$SHIRUDO_BIN" status --check &&
	[ "$(refusals uprobe_site_mismatch)" = 1 ] &&
	lines=$(wc -l <"$EVENTLOG") &&
	reconcile &&
	[ "$(wc -l <"$EVENTLOG")" = "$lines" ] &&
	[ "$(nr_link_pins)" = 2 ]
'

test_plan_success 'a pass goes on past a link its file refuses, and status lists the file' '
	place target &&
	load &&
	place mismatch &&
	[ "$(file_links)" = "on_call mismatch refused 0 $MISMATCH
on_call target attached 42 None
on_ret target attached 0 None" ] &&
	runs_without mismatch "refuses a link of its plan" &&
	reconcile &&
	[ "$(nr_link_pins)" = 2 ] &&
	[ "$(refusals uprobe_site_mismatch)" = 1 ] &&
	"$DIR/target" &&
	[ "$(hits)" = "1 42 1" ]
'

test_plan_success 'a link that asks to be skipped is left out of a file on overlayfs, and a pass puts it into the file of the layer' '
	place target &&
	overlaid "$SHIRUDO_BIN" upatch load "$LOAD" &&
	[ "$(nr_link_pins)" = 0 ] &&
	[ "$(file_links overlaid)" = "on_call target skipped 42 $OVERLAY
on_ret target skipped 0 $OVERLAY" ] &&
	overlaid "$SHIRUDO_BIN" status |
		grep -q "BinariesCovered *WARN .*$NAME on $DIR/target (refuses a link of its plan)" &&
	[ "$(refusals attach_target_overlay)" = 2 ] &&
	lines=$(wc -l <"$EVENTLOG") &&
	overlaid "$SHIRUDO_BIN" upatch reconcile &&
	[ "$(wc -l <"$EVENTLOG")" = "$lines" ] &&
	[ "$(nr_link_pins)" = 0 ] &&
	reconcile &&
	[ "$(nr_link_pins)" = 2 ] &&
	"$DIR/target" &&
	[ "$(hits)" = "1 42 1" ]
'

test_plan_success 'a load fails on a link into a file on overlayfs that does not ask to be skipped' '
	place target && place strict && place wanted &&
	[ "$(overlaid "$SHIRUDO_BIN" upatch load "$LOAD" --report=- 2>/dev/null |
		report_field category)" = attach_target_overlay ] &&
	[ ! -e "$PIN" ] &&
	load &&
	[ "$(nr_link_pins)" = 3 ]
'

test_plan_success 'an unload removes the links of every file' '
	place target &&
	load &&
	ln "$DIR/target" "$DIR/replaced" &&
	place target &&
	reconcile &&
	[ "$(nr_link_pins)" = 4 ] &&
	unload &&
	[ ! -e "$PIN" ]
'

test_done

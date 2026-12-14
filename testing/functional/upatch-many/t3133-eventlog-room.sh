#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3133 -- a link that its file refuses is recorded, or the command that
# met it fails. With eventlog.max_bytes set and room for one record, a
# load whose plan has such a link, which takes a record beside the load's
# own, is undone and fails with eventlog_full. With no room at all, a
# reconcile pass that meets the refusal keeps its links, writes no record
# and exits 1 with eventlog_full, and a pass records the refusal once the
# limit is gone. Loads and unloads of a fixture of t3108 fill the log, and
# the plan is the one of t3130.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
CONFIGS=${SHIRUDO_TEST_KEY_FIXTURES:?config image fixtures are not set}
NAME=shirudo-test-uprobe-plan
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
BUILD="$FIXTURES/shirudo-test-uprobe-target"
FILL=shirudo-test-many-01
PINS=/run/shirudo/bpffs/upatches
EVENTLOG=/var/lib/shirudo/eventlog
DIR=/tmp/shirudo-uprobe-plan
# The eventlog.max_bytes of the config-eventlog-limit image, and the room
# shirudo wants for a record.
LIMIT=131072
RECORD=4096
WORK=

fill_load() {
	"$SHIRUDO_BIN" upatch load "$FIXTURES/many/$FILL.upatch" \
		>/dev/null 2>&1
}

fill_unload() {
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/many/$FILL.unload.upatch" \
		>/dev/null 2>&1
}

restore() {
	"$SHIRUDO_BIN" image update "$CONFIGS/config-a" >/dev/null 2>&1 || true
	if [ -e "$PINS/$NAME" ]; then
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || true
	fi
	if [ -e "$PINS/$FILL" ]; then
		fill_unload || true
	fi
	rm -rf "$DIR" || true
	[ -z "$WORK" ] || rm -rf "$WORK" || true
}
trap restore EXIT
trap 'exit 1' HUP INT TERM

[ -s "$LOAD" ] || test_skip_all "missing uprobe-plan fixture"
[ -s "$UNLOAD" ] || test_skip_all "missing uprobe-plan unload fixture"
[ -s "$BUILD" ] || test_skip_all "missing uprobe target fixture"
[ -s "$FIXTURES/many/$FILL.upatch" ] || test_skip_all "missing the many fixtures"
[ -s "$CONFIGS/config-eventlog-limit.img" ] ||
	test_skip_all "missing the config image with an eventlog limit"

WORK=$(mktemp -d)

size() {
	stat -c %s "$EVENTLOG"
}

# place <name>: a new inode at DIR/<name>, a copy of the build the plan
# names.
place() {
	cp "$BUILD" "$DIR/$1.new" &&
	chmod 0755 "$DIR/$1.new" &&
	mv "$DIR/$1.new" "$DIR/$1"
}

# fill_past <bytes>: loads and unloads until the eventlog is larger than
# <bytes>. A pair adds two records, far less than the room one takes.
fill_past() {
	while [ "$(size)" -le "$1" ]; do
		fill_load || return 1
		fill_unload || return 1
	done
}

# Loads and unloads until the limit refuses one, so that no record fits.
fill_up() {
	while fill_load; do
		fill_unload || break
	done
	[ "$(size)" -gt $((LIMIT - RECORD)) ]
}

nr_link_pins() {
	find "$PINS/$NAME" -maxdepth 1 -name 'uprobe_link_*' | wc -l
}

refusals() {
	grep "\"type\":\"link_refused\"" "$EVENTLOG" |
		grep -c "\"name\":\"$NAME\""
}

test_expect_success 'a config image sets a limit above the eventlog' '
	[ "$(size)" -le $((LIMIT - 2 * RECORD)) ] &&
	"$SHIRUDO_BIN" image update "$CONFIGS/config-eventlog-limit" &&
	mkdir -p "$DIR" &&
	place target && place mismatch && place lenient
'

test_expect_success 'a load without room for the record of its refused link is undone' '
	fill_past $((LIMIT - 2 * RECORD)) &&
	before=$(size) &&
	! "$SHIRUDO_BIN" upatch load "$LOAD" --report=- \
		>"$WORK/report" 2>"$WORK/err" &&
	[ "$(report_field category <"$WORK/report")" = eventlog_full ] &&
	[ "$(report_field phase <"$WORK/report")" = tpm_extend ] &&
	grep -q "has no room below eventlog.max_bytes for the 2 records of $NAME and of its refused links" \
		"$WORK/err" &&
	[ ! -e "$PINS/$NAME" ] &&
	[ ! -e "/var/lib/shirudo/upatches/$NAME.upatch" ] &&
	[ "$(size)" = "$before" ]
'

test_expect_success 'a pass without room for the record keeps its links and fails' '
	rm -f "$DIR/mismatch" "$DIR/lenient" &&
	"$SHIRUDO_BIN" upatch load "$LOAD" &&
	[ "$(nr_link_pins)" = 2 ] &&
	fill_up &&
	place mismatch && place lenient &&
	before=$(size) &&
	! "$SHIRUDO_BIN" upatch reconcile --report=- \
		>"$WORK/report" 2>"$WORK/err" &&
	[ "$(report_field category <"$WORK/report")" = eventlog_full ] &&
	[ "$(report_field phase <"$WORK/report")" = tpm_extend ] &&
	grep -q "a refused link of $NAME program on_call is not recorded (category: eventlog_full)" \
		"$WORK/err" &&
	[ "$(nr_link_pins)" = 2 ] &&
	[ "$(refusals)" = 0 ] &&
	[ "$(size)" = "$before" ]
'

test_expect_success 'a pass records the refusal once the limit is gone' '
	"$SHIRUDO_BIN" image update "$CONFIGS/config-a" &&
	"$SHIRUDO_BIN" upatch reconcile &&
	[ "$(refusals)" = 1 ] &&
	[ "$(nr_link_pins)" = 2 ]
'

test_done

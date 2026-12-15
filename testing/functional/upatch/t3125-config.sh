#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3125 -- a config upatch puts its .rodata into a slot of its base's
# outer map. It loads only into a free slot, within the map, of a loaded
# base its signer signed too that is no config itself, upatch get shows
# the slot it fills, its unload leaves an empty map of zeros in the slot
# for the next config, and the base stays loaded while a config of its
# is.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
PINS=/run/shirudo/bpffs/upatches
BASE=shirudo-test-config-base
A=shirudo-test-config-a
B=shirudo-test-config-b
C=shirudo-test-config-c
OWN=shirudo-test-config-own
FAR=shirudo-test-config-far
NESTED=shirudo-test-config-nested

for n in $BASE $A $B $C; do
	[ -s "$FIXTURES/$n.upatch" ] && [ -s "$FIXTURES/$n.unload.upatch" ] ||
		test_skip_all "missing fixture $n"
done
for n in $OWN $FAR $NESTED; do
	[ -s "$FIXTURES/$n.upatch" ] || test_skip_all "missing fixture $n"
done

unload() {
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$1.unload.upatch" \
		>/dev/null 2>&1
}

WORK=$(mktemp -d)
restore() {
	for n in $A $B $C $BASE; do
		[ -d "$PINS/$n" ] && unload $n
	done
	rm -rf "$WORK"
}
trap restore EXIT HUP INT TERM

load() {
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$1.upatch" \
		--report=- 2>/dev/null
}

category() {
	load "$1" | report_field category
}

# What the base copied from the config in slot 0 the last time it ran.
seen() {
	sleep 0.1
	"$SHIRUDO_BIN" upatch map $BASE config_seen 2>/dev/null
}

test_expect_success 'a config whose base is not loaded is refused' '
	[ "$(category $A)" = base_missing ] &&
	[ ! -e "$PINS/$A" ]
'

test_expect_success 'a config loaded into its base is what the base reads' '
	require_loaded $BASE &&
	load $A >/dev/null &&
	[ -e "$PINS/$A/config" ] &&
	"$SHIRUDO_BIN" upatch list 2>/dev/null | grep -q "$A" &&
	seen | grep -qw 7
'

test_expect_success 'upatch map skips the outer map of a base with a config' '
	"$SHIRUDO_BIN" upatch map $BASE config_slots >"$WORK/slots.txt" &&
	grep -q "^Type: *array_of_maps" "$WORK/slots.txt" &&
	grep -q "^Status: *skipped: map of maps" "$WORK/slots.txt" &&
	"$SHIRUDO_BIN" upatch map --all >/dev/null 2>"$WORK/all.err" &&
	! grep -q config_slots "$WORK/all.err"
'

test_expect_success 'a second config for a held slot is refused' '
	[ "$(category $B)" = base_mismatch ] &&
	[ ! -e "$PINS/$B" ] &&
	[ -e "$PINS/$A/config" ]
'

test_expect_success 'a config with another signer than its base is refused' '
	[ "$(category $OWN)" = base_mismatch ] &&
	[ ! -e "$PINS/$OWN" ]
'

test_expect_success 'a config for a key past the end of the map is refused' '
	{ load $FAR || true; } >"$WORK/far.json" &&
	[ "$(report_field category <"$WORK/far.json")" = base_mismatch ] &&
	[ "$(report_field errno <"$WORK/far.json")" = 7 ] &&
	[ ! -e "$PINS/$FAR" ]
'

test_expect_success 'a config whose base is a config is refused' '
	[ "$(category $NESTED)" = base_mismatch ] &&
	[ ! -e "$PINS/$NESTED" ]
'

test_expect_success 'upatch get shows the slot a config fills' '
	"$SHIRUDO_BIN" upatch get $A >"$WORK/get.txt" &&
	grep -qx "Location: *config/$BASE/config_slots/0" "$WORK/get.txt" &&
	grep -qx "Program ID: *none" "$WORK/get.txt" &&
	grep -qx "Config base: *$BASE" "$WORK/get.txt" &&
	grep -qx "Config key: *0" "$WORK/get.txt" &&
	"$SHIRUDO_BIN" upatch get $A --json >"$WORK/get.json" &&
	[ "$(report_field upatch.location <"$WORK/get.json")" = "config/$BASE/config_slots/0" ] &&
	[ "$(report_field upatch.config_map <"$WORK/get.json")" = config_slots ]
'

test_expect_success 'a config takes a free slot beside another' '
	load $C >/dev/null &&
	[ -e "$PINS/$C/config" ]
'

test_expect_success 'the base stays while a config of its is loaded' '
	[ "$("$SHIRUDO_BIN" upatch unload "$FIXTURES/$BASE.unload.upatch" \
		--report=- 2>/dev/null |
		report_field category)" = base_in_use ] &&
	[ -e "$PINS/$BASE/link" ]
'

test_expect_success 'an unload leaves the base zeros, and the slot to the next config' '
	unload $A &&
	[ ! -e "$PINS/$A" ] &&
	! seen | grep -qw 7 &&
	load $B >/dev/null &&
	[ -e "$PINS/$B/config" ] &&
	seen | grep -qw 7
'

test_expect_success 'the base unloads once its configs are gone' '
	unload $B &&
	unload $C &&
	unload $BASE &&
	[ ! -e "$PINS/$BASE" ]
'

test_done

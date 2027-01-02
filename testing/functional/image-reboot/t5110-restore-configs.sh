#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t5110 -- a base upatch and a config upatch in its slot, restored by the
# next boot. The config sorts before its base by name, so the restore
# finds it in the slot only when it restores configs after the others:
# init completes, both are loaded, and the base reads the config again.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
: "${SHIRUDO_TEST_FIXTURES_DIR:?signed upatch fixtures are required}"
: "${SHIRUDO_TEST_RESULTS:?results that outlive the reboot are required}"
FIXTURES=$SHIRUDO_TEST_FIXTURES_DIR
BASE=shirudo-test-config-base
CONFIG=shirudo-test-config-a
PINS=/run/shirudo/bpffs/upatches
ARCHIVE=/var/lib/shirudo/upatches
for n in $BASE $CONFIG; do
	[ -s "$FIXTURES/$n.upatch" ] && [ -s "$FIXTURES/$n.unload.upatch" ] ||
		test_skip_all "missing fixture $n"
done

load() {
	"$SHIRUDO_BIN" upatch load "$FIXTURES/$1.upatch" \
		>/dev/null
}

unload() {
	"$SHIRUDO_BIN" upatch unload "$FIXTURES/$1.unload.upatch" \
		>/dev/null
}

# What the base copied from the config in slot 0 the last time it ran.
seen() {
	sleep 0.1
	"$SHIRUDO_BIN" upatch map $BASE config_seen 2>/dev/null
}

case ${SHIRUDO_TEST_BOOT:-1} in
1)
	test_expect_success 'a config fills the slot of its base' '
		load $BASE &&
		load $CONFIG &&
		[ -e "$PINS/$CONFIG/config" ] &&
		[ -e "$ARCHIVE/$BASE.upatch" ] &&
		[ -e "$ARCHIVE/$CONFIG.upatch" ] &&
		seen | grep -qw 7
	'
	;;
2)
	restore() {
		for n in $CONFIG $BASE; do
			[ ! -d "$PINS/$n" ] || unload $n 2>/dev/null || true
		done
	}
	trap restore EXIT
	trap 'exit 1' HUP INT TERM
	test_expect_success 'the boot restored the base and then its config' '
		[ -e "$PINS/$BASE/link" ] &&
		[ -e "$PINS/$CONFIG/config" ]
	'
	test_expect_success 'the base reads the restored config' '
		seen | grep -qw 7
	'
	test_expect_success 'the config unloads, then its base' '
		unload $CONFIG &&
		unload $BASE &&
		[ ! -e "$PINS/$CONFIG" ] && [ ! -e "$PINS/$BASE" ]
	'
	;;
*)
	test_expect_success 'the test knows the boot it runs in' 'false'
	;;
esac
test_done

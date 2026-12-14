#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t6161 -- the kernel puts a uprobe into the file of the layer that holds
# an overlay file's data. The first write to the overlay file copies it
# up, and the probe stays in the old copy while device, inode and build
# ID of the overlay file stay as they were: the file would run without
# its probes and nothing would tell. A load whose uprobe target is on
# overlayfs is refused with attach_target_overlay before any BPF is
# loaded, for a uprobe and for a uprobe.multi, and the same load on the
# file of the layer succeeds.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v unshare >/dev/null 2>&1 || test_skip_all "no unshare"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
TARGET="$FIXTURES/shirudo-test-uprobe-target"
RUNTIME=/tmp/shirudo-test-uprobe-target
NAMES="shirudo-test-uprobe shirudo-test-uprobe-multi"
PINS=/run/shirudo/bpffs/upatches
[ -s "$TARGET" ] || test_skip_all "missing uprobe target fixture"
for name in $NAMES; do
	[ -s "$FIXTURES/$name.upatch" ] && [ -s "$FIXTURES/$name.unload.upatch" ] ||
		test_skip_all "missing fixture $name"
	[ ! -e "$PINS/$name" ] || test_skip_all "$name is loaded"
done
W=/run/t6161
rm -rf "$W"
mkdir -p "$W/up" "$W/work"

cleanup() {
	for name in $NAMES; do
		if [ -e "$PINS/$name" ]; then
			"$SHIRUDO_BIN" upatch unload "$FIXTURES/$name.unload.upatch" \
				>/dev/null 2>&1 || true
		fi
	done
	rm -rf "$W" || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

cp "$TARGET" "$RUNTIME"

# overlaid_load <name>: the load of a fixture in a mount namespace where
# /tmp, which holds the probed binary, is an overlay over itself. The
# report goes to $W/report and the messages to $W/err.
overlaid_load() {
	unshare -m sh -c "mount --make-rprivate / &&
		mount -t overlay overlay -o lowerdir=/tmp,upperdir=$W/up,workdir=$W/work /tmp &&
		exec $SHIRUDO_BIN upatch load $FIXTURES/$1.upatch --report=-" \
		>"$W/report" 2>"$W/err"
}

# refused <name>: the overlaid load fails in target_verify and pins nothing.
refused() {
	! overlaid_load "$1" &&
	[ "$(report_field phase <"$W/report")" = target_verify ] &&
	[ "$(report_field category <"$W/report")" = attach_target_overlay ] &&
	grep -q "uprobe target $RUNTIME is on overlayfs" "$W/err" &&
	[ ! -e "$PINS/$1" ]
}

test_expect_success 'a uprobe whose target is on overlayfs is refused' '
	refused shirudo-test-uprobe
'

test_expect_success 'and so is a uprobe.multi' '
	refused shirudo-test-uprobe-multi
'

test_expect_success 'the same loads on the file of the layer succeed' '
	for name in $NAMES; do
		"$SHIRUDO_BIN" upatch load "$FIXTURES/$name.upatch" \
			>/dev/null 2>&1 &&
		[ -e "$PINS/$name/link" ] &&
		"$SHIRUDO_BIN" upatch unload "$FIXTURES/$name.unload.upatch" \
			>/dev/null 2>&1 &&
		[ ! -e "$PINS/$name" ] || exit 1
	done
'

test_done

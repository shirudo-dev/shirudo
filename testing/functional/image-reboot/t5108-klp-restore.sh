#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t5108 -- a klp upatch across a reboot: the next boot's init loads its
# livepatch again from the archive, from the initrd, lists it in the
# init event's set as a klp member and records no load of its own. A BPF
# upatch that watches the livepatch, whose name sorts before the klp
# upatch's, is restored after it, in its module.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?signed upatch fixtures are required}
F="$FIXTURES/shirudo-test-klp-a"
O="$FIXTURES/shirudo-test-klp-a-observer"
EVENTLOG=/var/lib/shirudo/eventlog
for f in "$F" "$F.unload" "$O" "$O.unload"; do
	[ -s "$f.upatch" ] || test_skip_all "missing fixture $f.upatch"
done

case ${SHIRUDO_TEST_BOOT:-1} in
1)
	test_expect_success 'a klp upatch and its observer are loaded before the reboot' '
		"$SHIRUDO_BIN" upatch load "$F.upatch" >/dev/null 2>&1 &&
		"$SHIRUDO_BIN" upatch load "$O.upatch" >/dev/null 2>&1 &&
		grep -qx "shirudo klp test a" /proc/cmdline
	'
	;;
2)
	test_expect_success 'the boot loaded its livepatch again from the archive' '
		grep -qx "shirudo klp test a" /proc/cmdline &&
		[ "$(cat /sys/kernel/livepatch/shirudo_klp_test_a/enabled)" = 1 ]
	'
	test_expect_success 'the init event lists it as a klp member and no load follows' '
		python3 - "$EVENTLOG" <<-PY
		import json, sys
		records = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
		last = max(i for i, r in enumerate(records) if r["type"] == "init")
		members = {m["name"]: m.get("type") for m in records[last]["set"]}
		assert members.get("shirudo-test-klp-a") == "klp", members
		assert "shirudo-test-klp-a-observer" in members, members
		assert not [r for r in records[last + 1:]
		            if r["type"] in ("klp_load", "upatch_load")], records[last + 1:]
		PY
	'
	test_expect_success 'the observer is restored in the livepatch module' '
		[ -e /run/shirudo/bpffs/upatches/shirudo-test-klp-a-observer/link_0 ] &&
		[ -e /run/shirudo/bpffs/upatches/shirudo-test-klp-a-observer/link_1 ]
	'
	test_expect_success 'their directives unload both' '
		"$SHIRUDO_BIN" upatch unload "$O.unload.upatch" >/dev/null 2>&1 &&
		"$SHIRUDO_BIN" upatch unload "$F.unload.upatch" >/dev/null 2>&1 &&
		! grep -q "shirudo klp test" /proc/cmdline
	'
	;;
*)
	test_expect_success 'the test knows the boot it runs in' 'false'
	;;
esac
test_done

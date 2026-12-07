#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t6161 -- container runtimes on cgroup v2 load a cgroup_device program
# and attach it to each container's cgroup. In strict enforcement
# lsm/bpf refuses the unsigned load with EACCES and counts
# LoadNotLoader; shared enforcement admits the same helper in t6160.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

H=helper/test-shared-bpf
[ -x "$H" ] || test_skip_all "test-shared-bpf helper not built"
CG=/sys/fs/cgroup/t6161-device.$$
trap 'rmdir "$CG" 2>/dev/null || :' EXIT

counter() {
	"$SHIRUDO_BIN" status --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["tamper_attempts"]["counters"][sys.argv[1]])
' "$1"
}

test_expect_success 'unsigned cgroup_device load is refused in strict enforcement' '
	mkdir -p "$CG" &&
	before=$(counter LoadNotLoader) &&
	result=$(./$H cgroup-device "$CG" || :) &&
	rmdir "$CG" &&
	[ "$result" = "prog_load errno=13" ] &&
	[ "$(counter LoadNotLoader)" -gt "$before" ]
'

test_done

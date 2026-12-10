#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t6160 -- bpf2 refuses a livepatch module to every task without runtime
# authority, by either system call and whatever key signed it, before the
# kernel checks its signature, and counts each refusal on the Livepatch
# integrity counter; a module that is no livepatch loads as before.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
MODULES="/lib/modules/$(uname -r)"
SAMPLE=$(find "$MODULES" -name livepatch-sample.ko | head -1)
[ -n "$SAMPLE" ] || test_skip_all "the kernel has no livepatch sample module"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
counter() {
	"$SHIRUDO_BIN" status --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["integrity_attempts"]["counters"][sys.argv[1]])
' "$1"
}
# Loads module $2 with system call $1, finit or init, and prints done or
# the name of the errno it fails with.
load() {
	python3 - "$1" "$2" <<-\PY
	import ctypes, errno, os, platform, sys
	FINIT_MODULE = {"x86_64": 313, "aarch64": 273, "riscv64": 273}
	INIT_MODULE = {"x86_64": 175, "aarch64": 105, "riscv64": 105}
	libc = ctypes.CDLL(None, use_errno=True)
	call, path = sys.argv[1], sys.argv[2]
	if call == "finit":
	    fd = os.open(path, os.O_RDONLY)
	    ret = libc.syscall(FINIT_MODULE[platform.machine()], fd, b"", 0)
	else:
	    data = open(path, "rb").read()
	    ret = libc.syscall(INIT_MODULE[platform.machine()], data,
	                       ctypes.c_ulong(len(data)), b"")
	print("done" if ret == 0 else errno.errorcode[ctypes.get_errno()])
	PY
}
# Writes module $1 without its signature to $2.
strip_signature() {
	python3 - "$1" "$2" <<-\PY
	import sys
	MARKER = b"~Module signature appended~\n"
	data = open(sys.argv[1], "rb").read()
	if not data.endswith(MARKER):
	    sys.exit("not signed: " + sys.argv[1])
	sig_len = int.from_bytes(data[-len(MARKER) - 4:-len(MARKER)], "big")
	open(sys.argv[2], "wb").write(data[:len(data) - len(MARKER) - 12 - sig_len])
	PY
}
counter Livepatch >/dev/null || test_skip_all "no Livepatch counter"

test_expect_success 'root cannot load a signed livepatch module by finit_module' '
	now=$(counter Livepatch) &&
	[ "$(load finit "$SAMPLE")" = EPERM ] &&
	[ "$(counter Livepatch)" -gt "$now" ] &&
	[ ! -e /sys/kernel/livepatch/livepatch_sample ]
'
test_expect_success 'root cannot load it by init_module either' '
	now=$(counter Livepatch) &&
	[ "$(load init "$SAMPLE")" = EPERM ] &&
	[ "$(counter Livepatch)" -gt "$now" ]
'
test_expect_success 'the refusal comes before the signature check' '
	strip_signature "$SAMPLE" "$W/unsigned.ko" &&
	now=$(counter Livepatch) &&
	signature=$(counter ModuleSignature) &&
	[ "$(load finit "$W/unsigned.ko")" = EPERM ] &&
	[ "$(counter Livepatch)" -gt "$now" ] &&
	[ "$(counter ModuleSignature)" -eq "$signature" ]
'
PLAIN=$(find "$MODULES" -name veth.ko | head -1)
if [ -n "$PLAIN" ]; then
	test_expect_success 'a module that is no livepatch loads as before' '
		now=$(counter Livepatch) &&
		result=$(load finit "$PLAIN") &&
		{ [ "$result" = done ] || [ "$result" = EEXIST ]; } &&
		[ "$(counter Livepatch)" -eq "$now" ]
	'
	# The kernel takes a livepatch tag from any entry of .modinfo; this
	# one takes the place of the license, in a module of another layout.
	test_expect_success 'a livepatch tag anywhere in .modinfo makes a livepatch' '
		strip_signature "$PLAIN" "$W/plain.ko" &&
		python3 - "$W/plain.ko" "$W/tagged.ko" <<-\PY &&
		import sys
		data = open(sys.argv[1], "rb").read()
		old, new = b"\0license=GPL v2\0", b"\0livepatch=YYYY\0"
		if data.count(old) != 1:
		    sys.exit("no single license entry")
		open(sys.argv[2], "wb").write(data.replace(old, new))
		PY
		now=$(counter Livepatch) &&
		[ "$(load init "$W/tagged.ko")" = EPERM ] &&
		[ "$(counter Livepatch)" -gt "$now" ]
	'
fi
test_expect_success 'status names the counter' '
	"$SHIRUDO_BIN" status >"$W/status" &&
	grep -q "^  Livepatch  *[1-9][0-9]*  livepatch loaded or changed by" "$W/status"
'
test_done

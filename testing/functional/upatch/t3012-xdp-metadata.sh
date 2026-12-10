#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3012 -- XDP programs at build: the section is xdp.frags, the signed
# metadata of the program names no device, and an attach script is what
# says which devices it goes on, so a program without one, a single-buffer
# program and a section with a device class mask are refused.
# Needs clang + shirudo-build (skips otherwise).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S="$(pwd)/../shirudo"
SHB="$(pwd)/../tools/shirudo-build/shirudo-build"
CHECK=helper/test-upatch-prog-metadata
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built"
[ -x "$CHECK" ] || test_skip_all "metadata helper not built"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

openssl req -x509 -newkey ML-DSA-87 -nodes -keyout "$WORK/k.pem" \
	-outform DER -out "$WORK/c.der" -days 1 -subj /CN=t3012 \
	>/dev/null 2>&1 || test_skip_all "OpenSSL ML-DSA unavailable"

cat >"$WORK/devices.lua" <<'EOF2'
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
function attach(input)
	return { links = {} }
end
EOF2

MANIFEST='#include "attach.h"
const struct attach_manifest manifest SEC(".rodata") = {
	.magic = ATTACH_MANIFEST_MAGIC,
	.version = UPATCH_ATTACH_SCRIPT_VERSION,
	.language = UPATCH_ATTACH_LANG_LUA,
	.api_version = 1,
	.sources = { "devices.lua" },
	.entrypoint = "attach",
};'

# build <name> <manifest> <section>...: a program for each section, named
# after its place, with the manifest when one is given.
build() {
	name=$1 manifest=$2
	shift 2
	{
		printf '%s\n' '// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause' \
			'#include "vmlinux.h"' '#include <bpf/bpf_helpers.h>' \
			'char _license[] SEC("license") = "Dual BSD/GPL";' \
			"$manifest"
		n=0
		for section; do
			printf 'SEC("%s")\nint pass%d(struct xdp_md *ctx) { return XDP_PASS; }\n' \
				"$section" "$n"
			n=$((n + 1))
		done
	} >"$WORK/$name.bpf.c"
	(cd .. && "$SHB" "$WORK/$name.bpf.c" -o "$WORK/$name.upatch" \
		--name "$name" --emit-artifacts --vmlinux vendor/linux/vmlinux.h \
		--key "$WORK/k.pem" --cert "$WORK/c.der") >"$WORK/log" 2>&1
}

# has_program <name> <info>: upatch info lists <name> as an xdp.frags
# program of the attach script.
has_program() {
	grep -A1 "^  Name: *$1\$" "$2" | grep -q "^  Section: *xdp.frags\$"
}

check_rejections() {
	for section in xdp xdp/ xdp/2 xdp/27 xdp/eth0 xdp/devmap xdp/cpumap \
		xdp.frags/ xdp.frags/devmap xdp.frags/cpumap; do
		if build refused "$MANIFEST" "$section"; then
			echo "section $section builds" >&2
			return 1
		fi
		grep -q "an XDP program takes the section xdp.frags" "$WORK/log" ||
			return 1
	done
}

test_expect_success 'an xdp.frags program with an attach script builds and names no device' '
	build xdp "$MANIFEST" xdp.frags &&
	"$CHECK" "$WORK/xdp.upatch" xdp &&
	"$S" upatch info "$WORK/xdp.upatch" >"$WORK/info" &&
	has_program pass0 "$WORK/info"
'

# An object has no source to look beside, so its script comes from the
# directory the build runs in.
test_expect_success 'an object input keeps the XDP kind and the script' '
	(cd "$WORK" && "$SHB" xdp.o -o object.upatch \
		--name xdp --key k.pem --cert c.der) &&
	"$CHECK" "$WORK/object.upatch" xdp &&
	"$S" upatch info "$WORK/object.upatch" >"$WORK/object.info" &&
	has_program pass0 "$WORK/object.info"
'

test_expect_success 'an XDP program without an attach script is refused' '
	! build bare "" xdp.frags &&
	grep -q "XDP program pass0 has no attach script" "$WORK/log"
'

test_expect_success 'a single-buffer program, a class mask and a map variant are refused' '
	check_rejections
'

test_expect_success 'two XDP programs of one upatch build, each for a script to name' '
	build pair "$MANIFEST" xdp.frags xdp.frags &&
	"$S" upatch info "$WORK/pair.upatch" >"$WORK/pair.info" &&
	has_program pass0 "$WORK/pair.info" &&
	has_program pass1 "$WORK/pair.info"
'

test_done

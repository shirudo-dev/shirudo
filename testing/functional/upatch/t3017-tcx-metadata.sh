#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3017 -- tcx programs at build: the section is tcx/ingress or
# tcx/egress and is where the direction comes from, the signed metadata
# of the program names no device, and an attach script is what says which
# devices it goes on. A program without one is refused, and so is every
# other section name of a classifier: one that says no direction, one
# that attaches through a qdisc, an action and a netkit program.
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
	-outform DER -out "$WORK/c.der" -days 1 -subj /CN=t3017 \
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
			case $section in
			xdp*) ctx=xdp_md verdict=XDP_PASS ;;
			*) ctx=__sk_buff verdict=TCX_NEXT ;;
			esac
			printf 'SEC("%s")\nint pass%d(struct %s *ctx) { return %s; }\n' \
				"$section" "$n" "$ctx" "$verdict"
			n=$((n + 1))
		done
	} >"$WORK/$name.bpf.c"
	(cd .. && "$SHB" "$WORK/$name.bpf.c" -o "$WORK/$name.upatch" \
		--name "$name" --emit-artifacts --vmlinux vendor/linux/vmlinux.h \
		--key "$WORK/k.pem" --cert "$WORK/c.der") >"$WORK/log" 2>&1
}

check_rejections() {
	for section in tc tc/ingress tc/egress tcx tcx/ tcx/eth0 \
		tcx/ingress/eth0 classifier action; do
		if build refused "$MANIFEST" "$section"; then
			echo "section $section builds" >&2
			return 1
		fi
		grep -q "a tcx program takes the section tcx/ingress or tcx/egress" \
			"$WORK/log" || {
			echo "section $section: $(cat "$WORK/log")" >&2
			return 1
		}
	done
}

test_expect_success 'a tcx program of each direction builds and names no device' '
	build ingress "$MANIFEST" tcx/ingress &&
	"$CHECK" "$WORK/ingress.upatch" tcx-ingress &&
	build egress "$MANIFEST" tcx/egress &&
	"$CHECK" "$WORK/egress.upatch" tcx-egress
'

# has_program <name> <section> <info>: upatch info lists <name> as a
# program of the attach script with that section.
has_program() {
	grep -A1 "^  Name: *$1\$" "$3" | grep -q "^  Section: *$2\$"
}

test_expect_success 'the programs of one upatch keep each its direction' '
	build tcx "$MANIFEST" tcx/ingress tcx/egress &&
	"$S" upatch info "$WORK/tcx.upatch" >"$WORK/info" &&
	has_program pass0 tcx/ingress "$WORK/info" &&
	has_program pass1 tcx/egress "$WORK/info"
'

test_expect_success 'a tcx program without an attach script is refused' '
	! build bare "" tcx/egress &&
	grep -q "tcx program pass0 has no attach script" "$WORK/log"
'

test_expect_success 'a classifier section that is neither tcx direction is refused' '
	check_rejections
'

test_expect_success 'a netkit program is refused' '
	! build netkit "$MANIFEST" netkit/primary &&
	grep -q "unsupported section .netkit/primary." "$WORK/log"
'

test_expect_success 'an XDP and a tcx program of one upatch build' '
	build both "$MANIFEST" xdp.frags tcx/ingress &&
	"$S" upatch info "$WORK/both.upatch" >"$WORK/both.info" &&
	has_program pass0 xdp.frags "$WORK/both.info" &&
	has_program pass1 tcx/ingress "$WORK/both.info"
'

test_done

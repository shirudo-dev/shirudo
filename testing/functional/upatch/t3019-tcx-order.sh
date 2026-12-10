#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3019 -- the order a tcx program declares at build: a struct
# attach_order names upatches whose tcx programs run after the program
# or before it, the build signs one entry for each program and upatch,
# and upatch info shows them. The build refuses an order that names no
# tcx program of the object, the upatch itself, a upatch twice, a name no
# upatch can have, a gap in a list or no upatch at all, and one without
# an attach manifest.
# Needs clang + shirudo-build (skips otherwise).

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S="$(pwd)/../shirudo"
SHB="$(pwd)/../tools/shirudo-build/shirudo-build"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

openssl req -x509 -newkey ML-DSA-87 -nodes -keyout "$WORK/k.pem" \
	-outform DER -out "$WORK/c.der" -days 1 -subj /CN=t3019 \
	>/dev/null 2>&1 || test_skip_all "OpenSSL ML-DSA unavailable"

cat >"$WORK/devices.lua" <<'EOF2'
-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
function attach(input)
	return { links = {} }
end
EOF2

MANIFEST='const struct attach_manifest manifest SEC(".rodata") = {
	.magic = ATTACH_MANIFEST_MAGIC,
	.version = UPATCH_ATTACH_SCRIPT_VERSION,
	.language = UPATCH_ATTACH_LANG_LUA,
	.api_version = 1,
	.sources = { "devices.lua" },
	.entrypoint = "attach",
};'

# order <variable> <program> <lists>: the declaration of one order.
order() {
	printf 'const struct attach_order %s SEC(".rodata") = {
	.magic = ATTACH_ORDER_MAGIC,
	.version = UPATCH_ATTACH_SCRIPT_VERSION,
	.program = "%s",
	%s
};\n' "$1" "$2" "$3"
}

# build <name> <declarations>: an XDP program and a tcx program of each
# direction, with the declarations.
build() {
	{
		printf '%s\n' '// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause' \
			'#include "vmlinux.h"' '#include <bpf/bpf_helpers.h>' \
			'#include "attach.h"' \
			'char _license[] SEC("license") = "Dual BSD/GPL";' \
			'SEC("xdp.frags") int drop(struct xdp_md *ctx) { return XDP_PASS; }' \
			'SEC("tcx/ingress") int in(struct __sk_buff *skb) { return TCX_NEXT; }' \
			'SEC("tcx/egress") int out(struct __sk_buff *skb) { return TCX_NEXT; }' \
			"$2"
	} >"$WORK/$1.bpf.c"
	(cd .. && "$SHB" "$WORK/$1.bpf.c" -o "$WORK/$1.upatch" \
		--name "$1" --emit-artifacts --vmlinux vendor/linux/vmlinux.h \
		--key "$WORK/k.pem" --cert "$WORK/c.der") >"$WORK/log" 2>&1
}

# refused <message> <declarations>
refused() {
	if build refused "$2"; then
		echo "builds: $2" >&2
		return 1
	fi
	grep -q "$1" "$WORK/log" || {
		cat "$WORK/log" >&2
		return 1
	}
}

# The lines of upatch info from one program to the next.
info_of() {
	sed -n "/Program: *$1 (/,/Program:/p" "$WORK/info"
}

test_expect_success 'upatch info shows the upatches a program runs before and after' '
	build ordered "$MANIFEST
$(order first in ".before = { \"zeta\", \"alpha\" }, .after = { \"decap\" },")" &&
	"$S" upatch info "$WORK/ordered.upatch" >"$WORK/info" &&
	info_of in >"$WORK/in" &&
	sed -n "s/^  Runs before: *//p" "$WORK/in" >"$WORK/before" &&
	printf "%s\n" alpha zeta >"$WORK/want" &&
	cmp "$WORK/before" "$WORK/want" &&
	grep -q "^  Runs after: *decap\$" "$WORK/in" &&
	info_of out >"$WORK/out" &&
	! grep -q "Runs" "$WORK/out"
'

test_expect_success 'the JSON form has both lists for every program' '
	"$S" upatch info --json "$WORK/ordered.upatch" >"$WORK/json" &&
	python3 -I - "$WORK/json" <<-\EOF
	import json, sys
	programs = json.load(open(sys.argv[1]))["attach_script"]["programs"]
	by = {p["name"]: (p["runs_before"], p["runs_after"]) for p in programs}
	assert by["in"] == (["alpha", "zeta"], ["decap"]), by
	assert by["out"] == ([], []), by
	assert by["drop"] == ([], []), by
	EOF
'

test_expect_success 'two declarations for one program add up' '
	build twice "$MANIFEST
$(order first out ".before = { \"b\" },")
$(order second out ".after = { \"a\" },")
$(order third in ".after = { \"a\" },")" &&
	"$S" upatch info "$WORK/twice.upatch" >"$WORK/info" &&
	info_of out >"$WORK/out" &&
	grep -q "^  Runs before: *b\$" "$WORK/out" &&
	grep -q "^  Runs after: *a\$" "$WORK/out" &&
	info_of in | grep -q "^  Runs after: *a\$"
'

test_expect_success 'an order names a tcx program of the object' '
	refused "names missing, which is no program of the object" "$MANIFEST
$(order o missing ".before = { \"a\" },")" &&
	refused "names drop, which is no tcx program" "$MANIFEST
$(order o drop ".before = { \"a\" },")" &&
	refused "attach order names no program" "$MANIFEST
$(order o "" ".before = { \"a\" },")"
'

test_expect_success 'an order names other upatches, each once' '
	refused "attach order of in names its own upatch" "$MANIFEST
$(order o in ".after = { \"refused\" },")" &&
	refused "attach order of in names a twice" "$MANIFEST
$(order o in ".before = { \"a\" }, .after = { \"a\" },")" &&
	refused "attach order of in names a twice" "$MANIFEST
$(order o in ".before = { \"a\" },")
$(order p in ".before = { \"a\" },")" &&
	refused "attach order of out names no upatch" "$MANIFEST
$(order o out "")"
'

test_expect_success 'a name no upatch can have and a gap in a list are refused' '
	refused "names .\.\./a., which no upatch can be called" "$MANIFEST
$(order o in ".before = { \"../a\" },")" &&
	refused "leaves a name empty before .b." "$MANIFEST
$(order o in ".after = { \"a\", \"\", \"b\" },")"
'

test_expect_success 'an order without an attach manifest is refused' '
	refused "attach order without an attach manifest" \
		"$(order o in ".before = { \"a\" },")"
'

test_done

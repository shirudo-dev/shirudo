#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3016 -- shirudo build --attach-module signs each fentry and fexit
# program in the module it names, and leaves the other programs alone;
# a module no program attaches in, and a name the kernel cannot give a
# module, are refused at build time.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

SHB=../tools/shirudo-build/shirudo-build
CHECK=helper/test-upatch-prog-metadata

command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -x "$CHECK" ] || test_skip_all "metadata helper not built"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"
[ -e ../vendor/libbpf/bpf/bpf_helpers.h ] || test_skip_all "no vendored bpf headers"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

openssl req -x509 -newkey ML-DSA-87 -nodes -keyout "$WORK/k.pem" \
	-outform DER -out "$WORK/c.der" -days 1 -subj "/CN=t3016" \
	>/dev/null 2>&1 || test_skip_all "openssl ML-DSA keygen failed (needs OpenSSL >= 3.5)"

case "$SHB" in
/*) B="$SHB" ;;
*)  B="$(pwd)/$SHB" ;;
esac

# Builds SEC("$1") in module $2 into $WORK/probe.upatch; the log is $WORK/log.
build_in_module() {
	cat > "$WORK/probe.bpf.c" <<EOF
// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("$1")
int probe(void *ctx)
{
	return 0;
}
EOF
	( cd .. && "$B" "$WORK/probe.bpf.c" -o "$WORK/probe.upatch" \
		--vmlinux vendor/linux/vmlinux.h --name module-tracing-test \
		--attach-module "$2" \
		--key "$WORK/k.pem" --cert "$WORK/c.der" ) >"$WORK/log" 2>&1
}

test_expect_success 'an fentry program is signed in its module' '
	build_in_module "fentry/shirudo_klp_test_a_show" shirudo_klp_test_a &&
	"$CHECK" "$WORK/probe.upatch" module shirudo_klp_test_a
'

test_expect_success 'a sleepable fexit program is signed in its module' '
	build_in_module "fexit.s/shirudo_klp_test_a_show" shirudo_klp_test_a &&
	"$CHECK" "$WORK/probe.upatch" module shirudo_klp_test_a
'

test_expect_success 'a module no fentry or fexit program attaches in is refused' '
	! build_in_module "lsm/file_open" shirudo_klp_test_a &&
	grep -q "no fentry or fexit program attaches there" "$WORK/log"
'

test_expect_success 'a name the kernel gives no module is refused' '
	! build_in_module "fentry/shirudo_klp_test_a_show" shirudo-klp-test-a &&
	grep -q "is not 1 to 55 characters" "$WORK/log"
'

test_expect_success 'an unload directive takes no module' '
	! "$B" --unload x --payload-sha256 \
		0000000000000000000000000000000000000000000000000000000000000000 \
		--attach-module m --key "$WORK/k.pem" --cert "$WORK/c.der" \
		>"$WORK/log" 2>&1 &&
	grep -q "attach-module takes a .bpf.c or a .bpf.o" "$WORK/log"
'

test_done

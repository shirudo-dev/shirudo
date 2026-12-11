#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t7006 -- bpm build signs, for a upatch that declares shirudo's policy
# maps, the section that has a target share them, with the attach script
# that names the files to label, as shirudo build does on the source
# alone; it refuses a Beefile with a policy table, and a upatch that
# declares one of the two maps.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build
CHECK=helper/test-upatch-prog-metadata

command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v tar >/dev/null 2>&1 || test_skip_all "no tar"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built"
[ -x "$CHECK" ] || test_skip_all "upatch metadata helper not built"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h"
openssl list -public-key-algorithms 2>/dev/null | grep -qi 'ML-DSA' ||
	test_skip_all "openssl without ML-DSA (needs OpenSSL >= 3.5)"

REPO=$(cd .. && pwd)
S="$REPO/shirudo"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

"$S" genkey --keys-dir "$WORK/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed"
mkdir -p "$WORK/pkg"
cp fixtures/policy-labels/Beefile fixtures/policy-labels/policy-labels.bpf.c \
	fixtures/policy-labels/policy-labels.lua "$WORK/pkg/"
ln -s "$REPO/vendor" "$WORK/pkg/vendor"
ln -s "$REPO/bpf" "$WORK/pkg/bpf"
case "$SHB" in
/*) B="$SHB" ;;
*)  B="$REPO/${SHB#../}" ;;
esac

export SHIRUDO_BUILD="$B"
test_expect_success 'bpm build packages the policy-labeled upatch' '
	( cd "$WORK" && "$S" bpm build pkg --version 1.0.0 \
		--keys-dir "$WORK/keys" \
		--vmlinux "$REPO/vendor/linux/vmlinux.h" ) >&2 &&
	test -s "$WORK/policy-labels-1.0.0.bee"
'
[ -s "$WORK/policy-labels-1.0.0.bee" ] || test_done

# Whether the upatch $1 shares the policy maps and signs the fixture's script.
shares_maps_and_signs_script() {
	"$CHECK" "$1" policy-maps &&
	"$S" upatch info --json "$1" >"$WORK/info.json" &&
	python3 -c "
import json, sys
script = json.load(open(sys.argv[1]))[\"attach_script\"]
assert [s[\"source_file\"] for s in script[\"sources\"]] == [\"policy-labels.lua\"], script
" "$WORK/info.json"
}

test_expect_success 'the packaged upatch shares the policy maps and signs its attach script' '
	tar -xOf "$WORK/policy-labels-1.0.0.bee" \
		policy-labels-1.0.0/upatches/policy-labels.upatch \
		>"$WORK/policy-labels.upatch" &&
	shares_maps_and_signs_script "$WORK/policy-labels.upatch"
'

test_expect_success 'bpm build refuses a Beefile with a policy table' '
	mkdir "$WORK/table" &&
	cp -P "$WORK/pkg/"* "$WORK/table/" &&
	{
		cat fixtures/policy-labels/Beefile &&
		printf "\n[[upatches.policy]]\nid = \"executable\"\nbit = 0x1\n" &&
		printf "paths = [\"/tmp/shirudo-policy-label-test/executable\"]\n"
	} >"$WORK/table/Beefile" &&
	! ( cd "$WORK" && "$S" bpm build table --version 1.0.0 \
		--keys-dir "$WORK/keys" \
		--vmlinux "$REPO/vendor/linux/vmlinux.h" ) 2>"$WORK/table.err" &&
	grep -q "is not a valid Beefile" "$WORK/table.err"
'

test_expect_success 'shirudo build on the source alone signs the same' '
	( cd "$REPO" && "$S" build "$WORK/pkg/policy-labels.bpf.c" \
		--keys-dir "$WORK/keys" --vmlinux vendor/linux/vmlinux.h \
		-o "$WORK/maps.upatch" ) >&2 &&
	shares_maps_and_signs_script "$WORK/maps.upatch"
'

cat >"$WORK/one-map.bpf.c" <<'SRC'
// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u64[2]);
} shirudo_task_policy SEC(".maps");

SEC("fentry/do_nanosleep")
int BPF_PROG(shirudo_test_one_policy_map)
{
	return 0;
}
SRC

test_expect_success 'a upatch that declares one of the two policy maps is refused' '
	! ( cd "$REPO" && "$S" build "$WORK/one-map.bpf.c" \
		--keys-dir "$WORK/keys" --vmlinux vendor/linux/vmlinux.h \
		-o "$WORK/one-map.upatch" ) 2>"$WORK/one-map.err" &&
	grep -q "the map shirudo_sock_policy is missing or differs" \
		"$WORK/one-map.err" &&
	test ! -e "$WORK/one-map.upatch"
'

test_done

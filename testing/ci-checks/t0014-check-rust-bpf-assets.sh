#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

cd "$(dirname "$0")/.."
. ./test-lib.sh
S=$(cd .. && pwd)/.github/scripts/check-rust-bpf-assets.sh
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

test_expect_success 'valid release assets pass' '
	printf "archive\n" >"$W/archive" &&
	printf "metadata\n" >"$W/rustc-vV.txt" &&
	(cd "$W" && sha256sum archive rustc-vV.txt >SHA256SUMS) &&
	sh "$S" "$W" archive rustc-vV.txt
'

test_expect_success 'a corrupted archive fails its checksum' '
	printf "corrupt\n" >"$W/archive" &&
	! sh "$S" "$W" archive rustc-vV.txt >"$W/out" 2>&1 &&
	grep -Fx "archive: FAILED" "$W/out"
'

test_expect_success 'a missing checksum is rejected' '
	(cd "$W" && sha256sum rustc-vV.txt >SHA256SUMS) &&
	! sh "$S" "$W" archive >"$W/out" 2>&1 &&
	grep -Fx "rust-bpf: missing or duplicate checksum for archive" "$W/out"
'

test_expect_success 'a duplicate checksum is rejected' '
	(cd "$W" && sha256sum archive archive >SHA256SUMS) &&
	! sh "$S" "$W" archive >"$W/out" 2>&1 &&
	grep -Fx "rust-bpf: missing or duplicate checksum for archive" "$W/out"
'

test_done

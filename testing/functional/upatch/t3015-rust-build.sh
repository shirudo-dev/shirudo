#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3015 -- build and sign a Rust upatch through the public command.
# A stub rustc records its arguments and supplies BPF bitcode, so the
# test can exercise object emission and packaging without a Rust sysroot.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHIRUDO_BUILD="$(pwd)/../tools/shirudo-build/shirudo-build"
export SHIRUDO_BUILD

clang=${SHIRUDO_CLANG_PATH:-/usr/bin/clang}
[ -x "$clang" ] || test_skip_all "no clang at $clang"
llc=${SHIRUDO_LLC_PATH:-/usr/bin/llc-23}
if [ -z "${SHIRUDO_LLC_PATH:-}" ] && [ ! -e "$llc" ]; then
	llc=${clang%/*}/llc
fi
[ -x "$llc" ] || test_skip_all "no llc at $llc"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHIRUDO_BUILD" ] ||
	test_skip_all "shirudo-build not built (make shirudo-build)"
[ -e ../vendor/linux/vmlinux.h ] ||
	test_skip_all "no vendor/linux/vmlinux.h"

work=
trap '[ -z "$work" ] || rm -rf "$work" || true' EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d)
version=$(make -s -C .. rust-version)
arch=$(uname -m)
[ "$arch" != riscv64 ] || arch=riscv64gc
test_rustup="$work/rustup home"
rustc="$test_rustup/toolchains/$version-$arch-unknown-linux-gnu/bin/rustc"
mkdir -p "$work/with spaces" "$work/test sysroot" "${rustc%/*}" \
	"$work/native sysroot/lib/rustlib/bpfel-unknown-none/lib"
RUSTC_TEST_SYSROOT="$work/native sysroot"
export RUSTC_TEST_SYSROOT
"$S" genkey --keys-dir "$work/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed (OpenSSL without ML-DSA?)"

"$clang" -target bpfel -mcpu=v4 -fno-jump-tables -g -O2 -emit-llvm -c \
	-isystem ../vendor/linux -I../vendor/libbpf fixtures/basic.bpf.c \
	-o "$work/fixture.bc"

RUSTC_TEST_ARGS="$work/args"
RUSTC_TEST_BITCODE="$work/fixture.bc"
export RUSTC_TEST_ARGS RUSTC_TEST_BITCODE
cat >"$rustc" <<'EOF'
#!/bin/sh
set -eu
case "$1" in
-vV)
	printf 'commit-hash: stub\nLLVM version: %s.0.0\n' "${RUSTC_TEST_LLVM:-23}"
	exit 0
	;;
--print)
	printf '%s\n' "$RUSTC_TEST_SYSROOT"
	exit 0
	;;
esac
printf '%s\n' "$@" >"$RUSTC_TEST_ARGS"
if [ "${RUSTC_TEST_EXIT:-0}" -ne 0 ]; then
	exit "$RUSTC_TEST_EXIT"
fi
while [ "$#" -gt 1 ]; do
	if [ "$1" = -o ]; then
		exec cp "$RUSTC_TEST_BITCODE" "$2"
	fi
	shift
done
exit 2
EOF
chmod +x "$rustc"
touch "$work/with spaces/first-upatch.bpf.rs" "$work/second-upatch.bpf.rs"

info() {
	"$S" upatch info "$1" --json >"$work/info" &&
	grep -Eq '"payload_type" *: *"bpf"' "$work/info" &&
	grep -Eq '"signature_len" *: *[1-9]' "$work/info" &&
	grep -Eq "\"signed_name\" *: *\"$2\"" "$work/info"
}

build() {
	RUSTUP_HOME="$test_rustup" "$S" build "$@"
}

expect_usage() {
	"$S" build "$@" && return 1
	[ "$?" -eq 2 ]
}

test_expect_success 'a Rust source becomes a signed BPF upatch beside it' '
	build "$work/with spaces/first-upatch.bpf.rs" \
		--rust-sysroot "$work/test sysroot" --keys-dir "$work/keys" &&
	info "$work/with spaces/first-upatch.bpf.upatch" first-upatch &&
	test ! -e "$work/with spaces/first-upatch.bpf.o" &&
	grep -Fqx -- "bpfel-unknown-none" "$RUSTC_TEST_ARGS" &&
	grep -Fqx -- "-Ctarget-cpu=v4" "$RUSTC_TEST_ARGS" &&
	grep -Fqx -- "-Cjump-tables=no" "$RUSTC_TEST_ARGS" &&
	grep -Fqx -- "-Cdebuginfo=2" "$RUSTC_TEST_ARGS" &&
	grep -Fqx -- "--emit=llvm-bc" "$RUSTC_TEST_ARGS" &&
	grep -Fqx -- "--sysroot" "$RUSTC_TEST_ARGS" &&
	grep -Fqx -- "$work/test sysroot" "$RUSTC_TEST_ARGS" &&
	grep -Fqx -- "$work/with spaces/first-upatch.bpf.rs" "$RUSTC_TEST_ARGS"
'

test_expect_success 'a .bpf.rs input keeps .bpf in the artifact paths' '
	build "$work/second-upatch.bpf.rs" \
		--keys-dir "$work/keys" --emit-artifacts &&
	info "$work/second-upatch.bpf.upatch" second-upatch &&
	test -s "$work/second-upatch.bpf.o" &&
	grep -Fqx -- "$work/native sysroot" "$RUSTC_TEST_ARGS"
'

test_expect_success 'Rust builds honor explicit output paths and names' '
	build "$work/second-upatch.bpf.rs" \
		--keys-dir "$work/keys" --name explicit -o "$work/output.upatch" \
		--emit-artifacts &&
	info "$work/output.upatch" explicit &&
	test -s "$work/output.o"
'

test_expect_success 'a plain .rs source is refused' '
	touch "$work/plain.rs" &&
	expect_usage "$work/plain.rs" --keys-dir "$work/keys"
'

test_expect_success 'build reports invalid Rust source options' '
	expect_usage "$work/with spaces/first-upatch.bpf.rs" --extra-cflags -O2 \
		>"$work/error" 2>&1 &&
	grep -Fq -- "--extra-cflags applies to C source" "$work/error" &&
	expect_usage fixtures/basic.bpf.c --rust-sysroot "$work/test sysroot" \
		>"$work/error" 2>&1 &&
	grep -Fq -- "--rust-sysroot requires a .bpf.rs input" "$work/error"
'

test_expect_success 'build reports a failing Rust compiler' '
	! RUSTC_TEST_EXIT=17 build "$work/second-upatch.bpf.rs" \
		--keys-dir "$work/keys" -o "$work/failed.upatch" \
		>"$work/error" 2>&1 &&
	grep -Fq -- "$rustc exited with status 17" "$work/error" &&
	test ! -e "$work/failed.upatch"
'

test_expect_success 'build identifies a missing Rust compiler' '
	! RUSTUP_HOME="$work/empty" "$S" build "$work/second-upatch.bpf.rs" \
		--keys-dir "$work/keys" -o "$work/missing.upatch" >"$work/error" 2>&1 &&
	grep -Fq "rustup toolchain install $version --profile minimal" "$work/error" &&
	test ! -e "$work/missing.upatch"
'

test_expect_success 'invalid Rust bitcode fails before signing' '
	printf "%s\n" "invalid LLVM module" >"$work/bad.bc" &&
	! RUSTC_TEST_BITCODE="$work/bad.bc" build "$work/second-upatch.bpf.rs" \
		--emit-artifacts --keys-dir "$work/keys" -o "$work/bad.upatch" &&
	test ! -e "$work/bad.upatch" &&
	test ! -e "$work/bad.o"
'

test_expect_success 'a Rust compiler with newer LLVM is refused' '
	! RUSTC_TEST_LLVM=999 build "$work/second-upatch.bpf.rs" \
		--keys-dir "$work/keys" -o "$work/newer.upatch" >"$work/error" 2>&1 &&
	grep -Fq "rustc uses LLVM 999, newer than LLVM " "$work/error" &&
	test ! -e "$work/newer.upatch"
'

test_expect_success 'an explicit Rust sysroot accepts matching compiler metadata' '
	printf "commit-hash: stub\n" >"$work/test sysroot/rustc-vV.txt" &&
	build "$work/second-upatch.bpf.rs" --rust-sysroot "$work/test sysroot" \
		--keys-dir "$work/keys" -o "$work/matching.upatch" &&
	info "$work/matching.upatch" second-upatch
'

test_expect_success 'an explicit Rust sysroot refuses another compiler commit' '
	printf "commit-hash: another\n" >"$work/test sysroot/rustc-vV.txt" &&
	! build "$work/second-upatch.bpf.rs" --rust-sysroot "$work/test sysroot" \
		--keys-dir "$work/keys" -o "$work/mismatch.upatch" >"$work/error" 2>&1 &&
	grep -Fq "rustc commit hash does not match" "$work/error" &&
	test ! -e "$work/mismatch.upatch" &&
	rm "$work/test sysroot/rustc-vV.txt"
'

with_test_sysroot() {
	if [ -n "${TEST_BPF_RELEASE_SYSROOT:-}" ]; then
		"$@"
	else
		"$@" --rust-sysroot "$TEST_BPF_SYSROOT"
	fi
}

if [ -n "${TEST_BPF_SYSROOT:-}${TEST_BPF_RELEASE_SYSROOT:-}" ]; then
	test_expect_success 'compile and sign the AF_ALG Rust crate' '
		with_test_sysroot "$S" build ../upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/mitigation/cve-2026-31431-af-alg-block.bpf.rs \
			--keys-dir "$work/keys" \
			--name af-alg -o "$work/real.upatch" &&
		info "$work/real.upatch" af-alg
	'
fi

test_done

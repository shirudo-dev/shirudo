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

repo=$(cd .. && pwd)
mkdir -p "$work/pkg/src"
ln -s "$repo/vendor" "$work/pkg/vendor"
ln -s "$repo/bpf" "$work/pkg/bpf"
touch "$work/pkg/src/guard.bpf.rs"
cp fixtures/basic.bpf.c "$work/pkg/basic.bpf.c"
"$llc" -march=bpfel -mcpu=v4 -filetype=obj "$work/fixture.bc" -o "$work/pkg/other.bpf.o"
cat >"$work/pkg/Beefile" <<'TOML'
[package]
name = "rust-test"
description = "Mixed-source package"
license = "BSD-2-Clause"

[[upatches]]
source = "src/guard.bpf.rs"

[[upatches]]
source = "other.bpf.o"

[[upatches]]
source = "basic.bpf.c"
TOML

build_package() (
	cd "$work" && "$repo/shirudo" bpm build pkg --keys-dir keys "$@"
)

check_members() {
	package="rust-test-${2:-1.0.0}"
	member="$package/upatches/$1"
	tar -xOf "$work/$package.bee" "$member.upatch" >"$work/load" &&
	tar -xOf "$work/$package.bee" "$member.unload.upatch" >"$work/unload" &&
	info "$work/load" "$1" &&
	"$S" upatch info --json "$work/unload" >"$work/directive" &&
	python3 - "$work/info" "$work/directive" <<'PYTHON'
import json
import sys
with open(sys.argv[1]) as load, open(sys.argv[2]) as unload:
    assert json.load(load)["payload_sha256"] == json.load(unload)["unload_payload_sha256"]
PYTHON
}

check_rust_metadata() {
	tar -xOf "$work/rust-test-1.0.0.bee" \
		rust-test-1.0.0/build-environment.json >"$work/environment" &&
	"$llc" --version >"$work/llc-version" &&
	python3 - "$work/environment" "$work/llc-version" <<'PYTHON'
import json
import sys
with open(sys.argv[1]) as metadata, open(sys.argv[2]) as llc:
    toolchain = json.load(metadata)["rust_toolchain"]
    assert toolchain["rustc_version"] == "commit-hash: stub\nLLVM version: 23.0.0\n"
    assert toolchain["llc_version"] == llc.read()
PYTHON
}

test_expect_success 'a Beefile packages Rust, C and object sources and their unloads' '
	RUSTUP_HOME="$test_rustup" build_package --version 1.0.0 --rust-sysroot "test sysroot" &&
	grep -Fqx -- "$work/test sysroot" "$RUSTC_TEST_ARGS" &&
	check_members guard &&
	check_members other &&
	check_members basic &&
	check_rust_metadata
'

test_expect_success 'bpm build diagnoses a missing Rust sysroot' '
	! RUSTUP_HOME="$test_rustup" build_package --version 2.0.0 \
		--rust-sysroot missing-dir >"$work/error" 2>&1 &&
	grep -Fq -- "--rust-sysroot missing-dir:" "$work/error" &&
	test ! -e "$work/rust-test-2.0.0.bee"
'

expect_package_usage() {
	build_package "$@" && return 1
	[ "$?" -eq 2 ]
}

test_expect_success 'a Rust-only Beefile accepts an existing --vmlinux and prints a note' '
	sed "9,13d" "$work/pkg/Beefile" >"$work/pkg/OnlyRust" &&
	RUSTUP_HOME="$test_rustup" build_package --version 1.2.0 --file pkg/OnlyRust \
		--vmlinux "$repo/vendor/linux/vmlinux.h" 2>"$work/error" &&
	grep -Fxq "bpm build: note: Rust members do not use --vmlinux yet" "$work/error" &&
	test -s "$work/rust-test-1.2.0.bee"
'

test_expect_success 'a Rust-only Beefile refuses an unresolvable --vmlinux' '
	! RUSTUP_HOME="$test_rustup" build_package --version 1.3.0 --file pkg/OnlyRust \
		--vmlinux missing-header >"$work/error" 2>&1 &&
	grep -Fq "bpm build: cannot resolve vmlinux.h missing-header:" "$work/error" &&
	test ! -e "$work/rust-test-1.3.0.bee"
'

test_expect_success 'a prebuilt-only Beefile accepts an existing --vmlinux and prints a note' '
	sed "6,8d;12,13d" "$work/pkg/Beefile" >"$work/pkg/OnlyObject" &&
	build_package --version 1.4.0 --file pkg/OnlyObject \
		--vmlinux "$repo/vendor/linux/vmlinux.h" 2>"$work/error" &&
	grep -Fxq "bpm build: note: no member uses --vmlinux" "$work/error" &&
	test -s "$work/rust-test-1.4.0.bee"
'

test_expect_success 'a prebuilt-only Beefile refuses an unresolvable --vmlinux' '
	! build_package --version 1.5.0 --file pkg/OnlyObject \
		--vmlinux missing-header >"$work/error" 2>&1 &&
	grep -Fq "bpm build: cannot resolve vmlinux.h missing-header:" "$work/error" &&
	test ! -e "$work/rust-test-1.5.0.bee"
'

test_expect_success 'a prebuilt-only Beefile refuses --rust-sysroot' '
	expect_package_usage --version 2.0.0 --file pkg/OnlyObject \
		--rust-sysroot missing-dir >"$work/error" 2>&1 &&
	grep -Fq -- "--rust-sysroot requires a .bpf.rs input" "$work/error" &&
	test ! -e "$work/rust-test-2.0.0.bee"
'

test_expect_success 'a failing Rust compiler prevents package creation' '
	! RUSTUP_HOME="$test_rustup" RUSTC_TEST_EXIT=17 build_package --version 2.0.0 >"$work/error" 2>&1 &&
	grep -Fq -- "$rustc exited with status 17" "$work/error" &&
	test ! -e "$work/rust-test-2.0.0.bee"
'

with_test_sysroot() {
	if [ -n "${TEST_BPF_RELEASE_SYSROOT:-}" ]; then
		"$@"
	else
		"$@" --rust-sysroot "$TEST_BPF_SYSROOT"
	fi
}

if [ -n "${TEST_BPF_SYSROOT:-}${TEST_BPF_RELEASE_SYSROOT:-}" ]; then
	af_alg=../upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/mitigation/cve-2026-31431-af-alg-block.bpf.rs
	test_expect_success 'compile and sign the AF_ALG Rust crate' '
		with_test_sysroot "$S" build "$af_alg" --keys-dir "$work/keys" \
			--name af-alg -o "$work/real.upatch" &&
		info "$work/real.upatch" af-alg
	'
	test_expect_success 'a mixed Beefile compiles real Rust and C sources' '
		cp "$af_alg" "$work/pkg/src/guard.bpf.rs" &&
		with_test_sysroot build_package --version 1.1.0 &&
		check_members guard 1.1.0 &&
		check_members basic 1.1.0 &&
		check_members other 1.1.0
	'
fi

test_done

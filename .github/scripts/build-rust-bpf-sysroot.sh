#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/scripts/build-rust-bpf-sysroot.sh -- build and verify BPF core
# libraries for an exact Rust release. LLVM 23 and zstd must be on PATH.
#
#   .github/scripts/build-rust-bpf-sysroot.sh <version> <new-output-dir>
#
# RUST_COMMIT, if set, must match the installed compiler's commit hash.

set -euo pipefail
export LC_ALL=C

die() {
	printf 'build-rust-bpf-sysroot: %s\n' "$*" >&2
	exit 1
}

require_tool() {
	if ! command -v "$1" >/dev/null; then
		printf 'build-rust-bpf-sysroot: %s not found; install %s\n' "$1" "$2" >&2
		exit 2
	fi
}

if [[ $# != 2 || ! "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	printf 'usage: %s <version> <new-output-dir>\n' "$0" >&2
	exit 2
fi
version=$1
output=$2
[[ ! -e "$output" ]] || die "Output path already exists: $output"
root=$(git rev-parse --show-toplevel)
target=bpfel-unknown-none
cpu=v4

require_tool rustup rustup
for tool in llc-23 llvm-ar-23 llvm-dis-23 llvm-nm-23; do
	require_tool "$tool" llvm-23
done
require_tool zstd zstd

work=
trap '[[ -z "$work" ]] || rm -rf "$work" || true' EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/shirudo-rust-bpf.XXXXXX")

unset RUSTC_BOOTSTRAP CARGO_ENCODED_RUSTFLAGS
rustup toolchain install "$version" --profile minimal --component rust-src \
	--no-self-update
rustc=$(rustup which --toolchain "$version" rustc)
"$rustc" -vV >"$work/rustc-vV.txt"
cat "$work/rustc-vV.txt"
grep -Fx "release: $version" "$work/rustc-vV.txt" >/dev/null ||
	die "Expected rustc $version"
if [[ -n "${RUST_COMMIT:-}" ]]; then
	grep -Fx "commit-hash: $RUST_COMMIT" "$work/rustc-vV.txt" >/dev/null ||
		die "Expected rustc commit $RUST_COMMIT"
fi
llc-23 --version >"$work/llc-version.txt"
sed -n '1,4p' "$work/llc-version.txt"

cat >"$work/Cargo.toml" <<'TOML'
[package]
name = "shirudo-bpf-sysroot"
version = "0.0.0"
edition = "2024"
publish = false

[lib]
path = "minimal.rs"

[profile.release]
panic = "abort"
codegen-units = 1
TOML

cat >"$work/minimal.rs" <<'RUST'
#![no_std]

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "socket")]
pub extern "C" fn minimal() -> usize {
    core::mem::size_of::<u32>()
}
RUST

cargo_args=(build --lib --release --target "$target" --target-dir target -Z build-std=core)
rustflags="-C target-cpu=$cpu -C jump-tables=no -C embed-bitcode=yes"
bootstrap=1
(
	cd "$work"
	RUSTC="$rustc" RUSTC_BOOTSTRAP=$bootstrap RUSTFLAGS=$rustflags \
		rustup run "$version" cargo "${cargo_args[@]}"
	{
		printf 'Compiler metadata is in rustc-vV.txt in the archive and as a separate asset.\n\n'
		printf "RUSTFLAGS='%s'\nRUSTC_BOOTSTRAP=%s\n" "$rustflags" "$bootstrap"
		printf 'rustup run %s cargo' "$version"
		printf ' %s' "${cargo_args[@]}"
		printf '\n\n'
		sed -n '/^\[profile\.release\]$/,$p' Cargo.toml
	} >build-info.txt
)

sysroot="$work/sysroot"
lib="$sysroot/lib/rustlib/$target/lib"
mkdir -p "$lib"
cp "$work/rustc-vV.txt" "$sysroot/rustc-vV.txt"
deps="$work/target/$target/release/build"
for crate in core compiler_builtins; do
	cp "$deps/$crate/"*/out/lib"$crate"-*.rlib "$lib/"
	# Rust's BPF target stores raw LLVM bitcode in its archive members.
	# Native targets store it in .llvmbc sections inside ELF objects.
	mkdir "$work/$crate"
	(
		cd "$work/$crate"
		llvm-ar-23 x "$lib/lib$crate-"*.rlib
		for obj in ./*.o; do
			llvm-dis-23 "$obj" -o /dev/null ||
				die "Expected LLVM bitcode in lib$crate member $obj"
		done
	)
	printf 'Verified LLVM bitcode in lib%s\n' "$crate"
done

verify() {
	local source=$1 name=$2 undefined
	shift 2
	"$rustc" --edition=2024 --crate-name "$name" \
		--target "$target" --sysroot "$sysroot" \
		-Ctarget-cpu="$cpu" -Cjump-tables=no -Copt-level=2 -Cdebuginfo=2 \
		-Cpanic=abort "$@" --emit=llvm-bc -o "$work/$name.bc" "$source"
	llc-23 -march=bpfel -mcpu="$cpu" -O=2 -filetype=obj \
		-o "$work/$name.o" "$work/$name.bc"
	undefined=$(llvm-nm-23 --undefined-only "$work/$name.o")
	[[ -z "$undefined" ]] || die "Undefined symbols in $name.o: $undefined"
	printf 'Verified %s.o with no undefined symbols\n' "$name"
}

archive="rust-std-$version-$target-$cpu.tar.zst"
(
	cd "$work"
	tar -C "$sysroot" --sort=name --owner=0 --group=0 --numeric-owner \
		--mtime=@0 -cf - lib rustc-vV.txt | zstd -q -o "$archive"
	sha256sum "$archive" rustc-vV.txt build-info.txt llc-version.txt >SHA256SUMS
)
mkdir "$work/unpacked"
tar -xf "$work/$archive" -C "$work/unpacked"
cmp "$work/rustc-vV.txt" "$work/unpacked/rustc-vV.txt"
sysroot="$work/unpacked"
verify "$work/minimal.rs" minimal --crate-type=cdylib -Clto=fat
verify "$root/testing/fixtures/rust-bpf-sysroot-af-alg.bpf.rs" af_alg --crate-type=lib

mkdir "$output"
mv "$work/$archive" "$work/rustc-vV.txt" "$work/build-info.txt" "$work/llc-version.txt" \
	"$work/SHA256SUMS" "$output/"

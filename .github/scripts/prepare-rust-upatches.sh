#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu
cd "$(git rev-parse --show-toplevel)"
if [ -r build/vm-toolchain.env ]; then
	# shellcheck source=/dev/null
	. build/vm-toolchain.env
fi
export BPF_VMLINUX_BTF="$PWD/artifacts/bpf-next-kernel-debs/vmlinux.btf"
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
unset RUSTC_BOOTSTRAP CARGO_ENCODED_RUSTFLAGS
version=$(make -s rust-version)
target=bpfel-unknown-none
tag=rust-bpf-sysroot-$version-v4
archive=rust-std-$version-$target-v4.tar.zst
scratch=${RUNNER_TEMP:-$HOME/dev/scratch/shirudo/rust-upatches}
mkdir -p "$scratch"
work=$(mktemp -d "$scratch/rust-ci.XXXXXXXX")
sysroot="$work/sysroot"
release="$work/release"
export LC_ALL=C
export sharedir="${sharedir:-/usr/local/share}"
installed="$sharedir/shirudo/rust-bpf/$version-v4"

printf 'Rust BPF sysroot: downloading %s\n' "$tag"
rustup toolchain install "$version" --profile minimal
mkdir "$release" "$sysroot"
gh release download "$tag" --repo shirudo-dev/shirudo --dir "$release"
.github/scripts/check-rust-bpf-assets.sh "$release" "$archive" rustc-vV.txt build-info.txt llc-version.txt
tar --zstd -xf "$release/$archive" -C "$sysroot"
cmp "$release/rustc-vV.txt" "$sysroot/rustc-vV.txt"
sudo install -d "$installed"
sudo cp -a "$sysroot/." "$installed/"
make -j"$(nproc)"
make -j"$(nproc)" shirudo-build
RUSTFLAGS="--sysroot=$sysroot" make -C testing -f Makefile.rust linked \
	CARGO="cargo +$version" BUILD_STD= OUT="$work/objects"

af_alg=upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/mitigation/cve-2026-31431-af-alg-block.bpf.rs
if [ "${GITHUB_ACTIONS:-}" = true ]; then
	# This step invokes shirudo before tests.sh raises the test shell's limit.
	sudo prlimit --pid "$$" --memlock=unlimited:unlimited
fi
export SHIRUDO_BUILD="$PWD/tools/shirudo-build/shirudo-build"

reject_installed_sysroot() {
	if ./shirudo build --bpf "$af_alg" -o "$work/rejected.upatch" \
		>"$work/error" 2>&1; then
		printf 'Rust BPF sysroot: accepted invalid compiler metadata\n' >&2
		return 1
	fi
	grep -F "$1" "$work/error"
}

(
	trap 'sudo install -m 0644 "$sysroot/rustc-vV.txt" "$installed/rustc-vV.txt"' EXIT
	sudo mv "$installed/rustc-vV.txt" "$work/installed-rustc-vV.txt"
	reject_installed_sysroot "cannot read $installed/rustc-vV.txt:"
	printf 'commit-hash: mismatch\n' >"$work/mismatch.txt"
	sudo install -m 0644 "$work/mismatch.txt" "$installed/rustc-vV.txt"
	reject_installed_sysroot 'rustc commit hash does not match'
)
./shirudo build --bpf --emit-artifacts "$af_alg" --name af-alg \
	-o "$work/objects/af-alg.bpf.upatch"
test -s "$work/objects/af-alg.bpf.o"
cargo +"$version" build --offline --locked --release --manifest-path vendor/bpf-rs/bpf-build/Cargo.toml
rm -f tools/shirudo-build/compile.o
make shirudo-build \
	SHIRUDO_BPF_BUILD_PATH="$PWD/vendor/bpf-rs/target/release/bpf-build" \
	SHIRUDO_BPF_SOURCE_PATH="$PWD/vendor/bpf-rs/bpf-progs/src/lib.rs"
for name in basic sleep-count; do
	./shirudo build --bpf --emit-artifacts --experimental-rust-core \
		"testing/fixtures/$name.bpf.rs" --rust-sysroot "$sysroot" \
		-o "$work/objects/$name.bpf.upatch"
	test -s "$work/objects/$name.bpf.o"
done
rm -f tools/shirudo-build/compile.o
make shirudo-build
{
	printf 'RUSTUP_HOME=%s\n' "$RUSTUP_HOME"
	printf 'TEST_BPF_RELEASE_SYSROOT=1\n'
	printf 'TEST_VM_RUST_OBJECTS=%s\n' "$work/objects"
} >>"${GITHUB_ENV:?}"

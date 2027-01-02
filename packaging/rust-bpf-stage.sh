#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# Stage the published BPF sysroot for the deb and RPM packages.
set -eu

version=$1
assets=$2
stage=$3
sharedir=$4
archive=rust-std-$version-bpfel-unknown-none-v4.tar.zst

rm -rf "$stage"
mkdir -p "$stage"
if [ -z "$assets" ]; then
	assets=$stage-assets
	rm -rf "$assets"
	mkdir -p "$assets"
	trap 'rm -rf "$assets"' EXIT HUP INT TERM
	url=https://github.com/shirudo-dev/shirudo/releases/download/rust-bpf-sysroot-$version-v4
	for file in "$archive" rustc-vV.txt SHA256SUMS; do
		curl -fsSL "$url/$file" -o "$assets/$file"
	done
fi
assets=$(CDPATH= cd "$assets" && pwd)
"$(dirname "$0")/../.github/scripts/check-rust-bpf-assets.sh" "$assets" "$archive" rustc-vV.txt
sha256sum "$assets/$archive" | cut -d" " -f1 >"$stage.sha256"
dest=$stage$sharedir/shirudo/rust-bpf/$version-v4
mkdir -p "$dest"
tar --zstd -xf "$assets/$archive" -C "$dest"
cmp "$assets/rustc-vV.txt" "$dest/rustc-vV.txt"

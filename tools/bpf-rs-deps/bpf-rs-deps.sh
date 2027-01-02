#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# Refresh all bpf-rs sources from a checkout and build the host tools.
set -eu
: "${BPF_RS_SRC:?set BPF_RS_SRC to a bpf-rs checkout}"
root=$(git rev-parse --show-toplevel)
version=$(make -s -C "$root" rust-version)
source=$(cd "$BPF_RS_SRC" && pwd)
for file in Cargo.toml Cargo.lock README.md LICENSE bpf-progs/Cargo.toml bpf-build/Cargo.toml bpf-btf/Cargo.toml bpf-shim/Cargo.toml bpf-go/Cargo.toml; do
	[ -f "$source/$file" ] || { printf 'missing %s\n' "$source/$file" >&2; exit 1; }
done
commit=$(git -C "$source" rev-parse HEAD 2>/dev/null || echo unknown)
describe=$(git -C "$source" describe --always --tags 2>/dev/null || echo unknown)
scratch="$HOME/dev/scratch/shirudo/bpf-rs-deps"
mkdir -p "$scratch"
tmp=$(mktemp -d "$scratch/sync.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
for file in Cargo.toml Cargo.lock README.md LICENSE; do cp "$source/$file" "$tmp/"; done
for crate in bpf-progs bpf-build bpf-btf bpf-shim bpf-go; do
	mkdir -p "$tmp/$crate"
	cp "$source/$crate/Cargo.toml" "$tmp/$crate/"
	cp -R "$source/$crate/src" "$tmp/$crate/"
	if [ -d "$source/$crate/tests" ]; then cp -R "$source/$crate/tests" "$tmp/$crate/"; fi
	for file in build.rs README.md API.md; do
		if [ -f "$source/$crate/$file" ]; then cp "$source/$crate/$file" "$tmp/$crate/"; fi
	done
done
vendor="$root/vendor/bpf-rs"
for crate in bpf-progs bpf-build bpf-btf bpf-shim bpf-go; do rm -rf "${vendor:?}/$crate"; mv "$tmp/$crate" "$vendor/"; done
for file in Cargo.toml Cargo.lock README.md LICENSE; do cp "$tmp/$file" "$vendor/$file"; done
{
	printf '# Written by tools/bpf-rs-deps/bpf-rs-deps.sh; do not edit.\n'
	printf 'source=%s\ncommit=%s\ndescribe=%s\nupdated=%s\n' "$source" "$commit" "$describe" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} >"$vendor/COMMIT"
cargo "+$version" build --offline --locked --manifest-path "$vendor/Cargo.toml" -p bpf-build -p bpf-btf -p bpf-shim -p bpf-go

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# Check that the installed operator finds the packaged Rust BPF sysroot.
set -eu

version=$(make -s rust-version)
if ! command -v rustup >/dev/null 2>&1; then
	rustup-init -y --no-modify-path --default-toolchain none
	PATH="$HOME/.cargo/bin:$PATH"
	export PATH
fi
rustup toolchain install "$version" --profile minimal
source=upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/mitigation/cve-2026-31431-af-alg-block.bpf.rs
shirudo build --bpf "$source" --name af-alg -o /tmp/af-alg-package.upatch
test -s /tmp/af-alg-package.upatch

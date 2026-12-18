#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu
cd "$(git rev-parse --show-toplevel)"
version=$(make -s rust-version)
if ! rustup which --toolchain "$version" rustc >/dev/null 2>&1; then
	rustup toolchain install "$version" --profile minimal
fi
cargo "+$version" build --offline --locked --manifest-path vendor/bpf-rs/Cargo.toml
cargo "+$version" test --offline --locked --manifest-path vendor/bpf-rs/Cargo.toml --workspace

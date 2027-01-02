#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu

cd "$(dirname "$0")/../.."
if command -v rustup-init >/dev/null 2>&1; then
	rustup-init -y --default-toolchain none --profile minimal
	PATH="$HOME/.cargo/bin:$PATH"
	export PATH
fi
rustup toolchain install "$(make -s rust-version)" --profile minimal

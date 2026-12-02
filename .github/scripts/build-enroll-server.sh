#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/scripts/build-enroll-server.sh -- build the release programs of
# the crate tools/backend/enroll-server, the enrollment, tree and
# upatch services, for the end2end tier, which takes them from
# target/release when END2END_ENROLL_SERVER names the first.
# The suite runs under sudo, where rustup's toolchain is not set up, so
# CI builds them before it. The build is --locked: a dependency moves
# only with Cargo.lock.
#
#   .github/scripts/build-enroll-server.sh
#
# Needs cargo with the toolchain rust-toolchain.toml pins, a C compiler
# and cmake; in CI, .github/scripts/install-rust.sh provides them.

set -eu

cd "$(dirname "$0")/../../tools/backend/enroll-server"
command -v cargo >/dev/null 2>&1 || {
	printf 'build-enroll-server: cargo not found; run .github/scripts/install-rust.sh\n' >&2
	exit 2
}
cargo build --release --locked

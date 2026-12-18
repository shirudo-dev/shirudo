#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/scripts/rust-core-e2e.sh -- run the experimental Rust BPF path
# on a runner prepared by tests.sh and prepare-rust-upatches.sh.

set -eu
cd "$(git rev-parse --show-toplevel)"
# shellcheck source=/dev/null
. build/vm-toolchain.env
export PATH LD_LIBRARY_PATH PKG_CONFIG_PATH
version=$(make -s rust-version)
TEST_BPF_SYSROOT="${sharedir:-/usr/local/share}/shirudo/rust-bpf/$version-v4"
export TEST_BPF_SYSROOT
export KERNEL_DIR="$PWD/artifacts/bpf-next-kernel-debs"
exec testing/fixtures/rust-core/run.sh

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# Record the hosted runner and apply the current advisory driver to the
# checked-out historical proof baseline.

set -eu

results=build/clight/results
mkdir -p "$results"

cpu_count=$(nproc)
arch=$(uname -m)
mem_kib=$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo)
{
	printf 'Driver %s\n' "$(git -C driver rev-parse HEAD)"
	printf 'Image %s %s\n' "${ImageOS:-unknown}" "${ImageVersion:-unknown}"
	printf 'Architecture %s\n' "$arch"
	printf 'vCPUs %s\n' "$cpu_count"
	printf 'RAM KiB %s\n' "$mem_kib"
	LC_ALL=C lscpu
} >"$results/runner.txt"
cat "$results/runner.txt"

if [ "$arch" != x86_64 ] || [ "$cpu_count" -ne 4 ] ||
   [ "$mem_kib" -lt "$((14 * 1024 * 1024))" ] ||
   [ "$mem_kib" -gt "$((17 * 1024 * 1024))" ]; then
	printf '%s\n' 'Expected the public ubuntu-24.04 x64 runner with 4 vCPUs and 16 GB RAM' >&2
	exit 1
fi

cmp -s driver/testing/proofs/lean4/lean-toolchain testing/proofs/lean4/lean-toolchain
install -m 0755 driver/.github/scripts/clight.sh .github/scripts/clight.sh
cp driver/testing/proofs/clight/shadow.py testing/proofs/clight/shadow.py

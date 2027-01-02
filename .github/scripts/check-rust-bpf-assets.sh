#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu
assets=$1
shift
cd "$assets"
for file do
	[ "$(awk -v file="$file" '$2 == file || $2 == "*" file { n++ } END { print n+0 }' SHA256SUMS)" -eq 1 ] || {
		printf 'rust-bpf: missing or duplicate checksum for %s\n' "$file" >&2
		exit 1
	}
	awk -v file="$file" '$2 == file || $2 == "*" file' SHA256SUMS |
		sha256sum --strict --check
done

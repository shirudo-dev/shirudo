#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu
objects=$1
keys=$2
dest=$3
root=$(cd "$(dirname "$0")/../.." && pwd)
SHIRUDO_BUILD="$root/tools/shirudo-build/shirudo-build"
export SHIRUDO_BUILD
mkdir -p "$dest"
cd "$objects"
for name in af-alg rust-noatime rust-userns-unshare-counter rust-fentry-fexit; do
	"$root/shirudo" build "$name.bpf.o" --name "$name" --keys-dir "$keys" -o "$dest/$name.upatch"
	digest=$("$root/shirudo" upatch info --json "$dest/$name.upatch" | jq -er .payload_sha256)
	"$root/shirudo" build --unload "$name" --payload-sha256 "$digest" \
		--keys-dir "$keys" -o "$dest/$name.unload.upatch"
done

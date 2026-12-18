#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu

here=$(cd "$(dirname "$0")" && pwd)
pkg=$(dirname "$here")
root=$(cd "$pkg/../.." && pwd)
clang=${CLANG:-clang}
bpftool=${BPFTOOL:-bpftool}
work=$(mktemp -d)
pin=/sys/fs/bpf/metrics-bridge-test-$$

cleanup() {
	rm -rf "$pin" "$pin-maps" "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

"$clang" -target bpf -mcpu=v4 -fno-jump-tables -O2 -g \
	-Wall -Wextra -Wshadow -Wtype-limits -Werror \
	-Wno-missing-declarations -Wno-unused-parameter \
	-I"$root/vendor/linux" -I"$root/vendor/libbpf" -I"$root/bpf/lib" \
	-c "$pkg/metrics-bridge.bpf.c" -o "$work/metrics-bridge.o"
mkdir "$pin-maps"
"$bpftool" prog loadall "$work/metrics-bridge.o" "$pin" autoattach pinmaps "$pin-maps"

python3 - "$bpftool" "$pin-maps" <<'PY'
import json
import os
import struct
import subprocess
import sys

bpftool, maps = sys.argv[1:]
token = b"00000000000000000000000000000001"
path = "/.shirudo-m/v2/c/" + token.decode("ascii") + "/pqctls.pin_rewrites/1"


def octets(data):
    return [f"{value:02x}" for value in data]


def report():
    try:
        os.stat(path)
    except FileNotFoundError:
        pass


fd = os.pidfd_open(os.getpid())
try:
    subprocess.run([bpftool, "map", "update", "pinned", maps + "/java_metrics",
                    "key", "hex", *octets(struct.pack("=i", fd)),
                    "value", "hex", *octets(token + bytes(40))],
                   pass_fds=(fd,), check=True)
    report()
    report()
    child = os.fork()
    if child == 0:
        report()
        os._exit(0)
    assert os.waitpid(child, 0)[1] == 0
    rows = json.loads(subprocess.check_output(
        [bpftool, "-j", "map", "dump", "pinned", maps + "/metrics"]))
    assert len(rows) == 1, rows
    row = rows[0]["formatted"]
    assert row["key"]["name"] == "pqctls.pin_rewrites", row
    assert row["value"]["value"] == 2, row
finally:
    os.close(fd)
PY
luajit "$here/decode.lua" "$pkg/decoders/metrics.lua" --synthetic 512 >/dev/null

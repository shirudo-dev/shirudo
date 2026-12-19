#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatches/metrics-bridge/test/run-tests.sh -- test the metrics-bridge program
# and its decoders on a Linux host, outside shirudo.
#
#   sudo upatches/metrics-bridge/test/run-tests.sh
#
# The program is compiled as shirudo-build compiles it, loaded and
# attached with bpftool, and driven by a Python process that maps a file
# named libjvm.so executable, as a JVM does, and reports with stat(). It
# does not go through the signed loader, so it shows that the program,
# the path rules and the decoders work on this kernel, not that shirudo
# loads and exports them: t3125-metrics-bridge does that. Needs root,
# clang 23, bpftool, python3 and luajit.
#
#   CLANG    the compiler. Default: clang
#   BPFTOOL  Default: bpftool
#
# Exit status: 0 when every case passes, 1 when one fails, 2 when the
# test cannot run.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
pkg=$(dirname "$here")
root=$(cd "$pkg/../.." && pwd)
clang=${CLANG:-clang}
bpftool=${BPFTOOL:-bpftool}
work=
pin=

cleanup() {
	[ -z "$pin" ] || rm -rf "$pin" "$pin-maps"
	[ -z "$work" ] || rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

die() {
	printf 'run-tests: %s\n' "$1" >&2
	exit 2
}

[ "$(id -u)" -eq 0 ] || die "needs root"
for tool in "$clang" "$bpftool" python3 luajit; do
	command -v "$tool" >/dev/null || die "needs $tool"
done
work=$(mktemp -d)

"$clang" -target bpf -mcpu=v4 -fno-jump-tables -O2 -g \
	-Wall -Wextra -Wshadow -Wtype-limits -Werror \
	-Wno-missing-declarations -Wno-unused-parameter \
	-I"$root/vendor/linux" -I"$root/vendor/libbpf" -I"$root/bpf/lib" \
	-c "$pkg/metrics-bridge.bpf.c" -o "$work/metrics-bridge.o" ||
	die "cannot compile the program"
pin=/sys/fs/bpf/metrics-bridge-test-$$
mkdir "$pin-maps"
"$bpftool" prog loadall "$work/metrics-bridge.o" "$pin" autoattach pinmaps "$pin-maps" ||
	die "cannot load the program"

python3 - "$bpftool" "$pin-maps" "$work" <<'PY'
import json
import mmap
import os
import subprocess
import sys

bpftool, maps, work = sys.argv[1:]
nonce = os.urandom(16).hex()
other = os.urandom(16).hex()
fails = 0


def report(kind, token, name, n):
    try:
        os.stat(f"/.shirudo-m/v2/{kind}/{token}/{name}/{n}")
    except FileNotFoundError:
        pass


def dump(name):
    return json.loads(subprocess.check_output(
        [bpftool, "-j", "map", "dump", "pinned", f"{maps}/{name}"]))


def value(name):
    return sum(r["formatted"]["value"]["value"] for r in dump("metrics")
               if r["formatted"]["key"]["name"] == name)


def stat(index):
    return sum(v["value"] for r in dump("metric_stats")
               if r["formatted"]["key"] == index for v in r["formatted"]["values"])


def expect(what, got, want):
    global fails
    if got == want:
        print(f"  ok   {what}")
    else:
        fails += 1
        print(f"  FAIL {what}: got {got}, want {want}")


report("c", nonce, "pqctls.pin_rewrites", 1)
expect("a process that maps no libjvm.so is unauthorized", stat(3), 1)

library = os.path.join(work, "libjvm.so")
with open(library, "wb") as f:
    f.write(b"\0" * 4096)
with open(library, "rb") as src, mmap.mmap(
    src.fileno(), 4096, mmap.MAP_PRIVATE, mmap.PROT_READ | mmap.PROT_EXEC
):
    report("c", nonce, "agent.enroll", 1)
    report("c", nonce, "pqctls.pin_rewrites", 1)
    report("c", nonce, "pqctls.pin_rewrites", 1)
    report("g", nonce, "pqctls.mode_strict", 1)
    expect("the first report binds the nonce, and reports under it count",
           value("pqctls.pin_rewrites"), 2)
    expect("a gauge keeps the value", value("pqctls.mode_strict"), 1)
    expect("agent.enroll binds and counts nowhere", stat(0), 3)

    report("c", other, "pqctls.pin_rewrites", 1)
    report("c", other, "agent.enroll", 1)
    report("c", nonce, "other.hits", 1)
    child = os.fork()
    if child == 0:
        report("c", nonce, "pqctls.pin_rewrites", 1)
        os._exit(0)
    os.waitpid(child, 0)
    expect("another nonce, a name not allowed and a child are unauthorized",
           stat(3), 5)
    report("c", nonce, "Bad-Name", 1)
    expect("a path that breaks a rule is rejected", stat(1), 1)
    expect("nothing else counted", value("pqctls.pin_rewrites"), 2)

sys.exit(1 if fails else 0)
PY

luajit "$here/decode.lua" "$pkg/decoders/metrics.lua" --synthetic 512 >/dev/null ||
	{ echo '  FAIL 512 entries of the longest name decode'; exit 1; }
echo '  ok   512 entries of the longest name decode'

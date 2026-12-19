#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Run the interim Rust BPF build, plain load, portability and guest checks.
# TEST_BPF_SYSROOT selects a BPF sysroot for the pinned stable toolchain.
# KERNEL_DIR holds a staged test kernel. TEST_VM_RUST_OBJECTS holds the
# existing Rust fixture objects and decoder for the guest bundle.
# BPF_CORE_E2E_WORK_DIR optionally reuses this script's work directory.

set -eu

cd "$(git rev-parse --show-toplevel)"
: "${TEST_BPF_SYSROOT:?set TEST_BPF_SYSROOT to its BPF sysroot}"
: "${KERNEL_DIR:?set KERNEL_DIR to the staged test kernel directory}"
mode=${1:-all}
case "$mode" in
all|--host-only) ;;
*) printf 'usage: %s [--host-only]\n' "$0" >&2; exit 2 ;;
esac

scratch="$HOME/dev/scratch/shirudo/bpf-rs-e2e"
mkdir -p "$scratch"
if [ -n "${BPF_CORE_E2E_WORK_DIR:-}" ]; then
	work=$BPF_CORE_E2E_WORK_DIR
	case "$work" in /*) ;; *) printf 'BPF_CORE_E2E_WORK_DIR must be absolute\n' >&2; exit 2 ;; esac
	mkdir -p "$work"
else
	work=$(mktemp -d "$scratch/run.XXXXXXXX")
fi
printf 'logs and artifacts: %s\n' "$work"
export CARGO_TARGET_DIR="$work/cargo"
export CARGO_INCREMENTAL=0

make BPF_VMLINUX_BTF="$KERNEL_DIR/vmlinux.btf" >"$work/build.log" 2>&1
export BPF_VMLINUX_H="$PWD/vendor/linux/vmlinux.h"
export BPF_BTF="$KERNEL_DIR/vmlinux.btf"
version=$(make -s rust-version)
BPF_RUSTC=$(rustup which --toolchain "$version" rustc)
export BPF_RUSTC
export BPF_CRATE_SOURCE="$PWD/vendor/bpf-rs/bpf-progs/src/lib.rs"
export BPF_SYSROOT="$TEST_BPF_SYSROOT"
cargo +"$(make -s rust-version)" build --offline --locked --manifest-path vendor/bpf-rs/bpf-btf/Cargo.toml >"$work/btf-build.log" 2>&1
cargo +"$(make -s rust-version)" build --offline --locked --manifest-path vendor/bpf-rs/bpf-build/Cargo.toml >"$work/driver-build.log" 2>&1
"$CARGO_TARGET_DIR/debug/bpf-btf" "$BPF_BTF" --kfunc bpf_strlen \
	file:f_flags,f_inode inode:i_ino >"$work/kernel-types.rs"
export BPF_KERNEL_TYPES="$work/kernel-types.rs"
cargo +"$(make -s rust-version)" run --offline --quiet --locked --manifest-path testing/fixtures/rust-core/example/Cargo.toml \
	>"$work/example-path.log" 2>"$work/cargo-build.log"
example=$(sed -n 's/^BPF object: //p' "$work/example-path.log")
[ -s "$example" ] || { printf 'example object missing\n' >&2; exit 1; }
rm -f tools/shirudo-build/compile.o
env -u BPF_VMLINUX_H make shirudo-build \
	BPF_VMLINUX_BTF="$KERNEL_DIR/vmlinux.btf" \
	SHIRUDO_BPF_BUILD_PATH="$CARGO_TARGET_DIR/debug/bpf-build" \
	SHIRUDO_BPF_SOURCE_PATH="$BPF_CRATE_SOURCE" >>"$work/build.log" 2>&1
cp tools/shirudo-build/shirudo-build "$work/shirudo-build"
rm -f tools/shirudo-build/compile.o
env -u BPF_VMLINUX_H make shirudo-build \
	BPF_VMLINUX_BTF="$KERNEL_DIR/vmlinux.btf" >>"$work/build.log" 2>&1
source=testing/fixtures/rust-core/example/program.bpf.rs
"$work/shirudo-build" "$source" --experimental-rust-core \
	--vmlinux "$BPF_VMLINUX_H" \
	--rust-sysroot "$TEST_BPF_SYSROOT" --bpf --emit-artifacts \
	-o "$work/program.upatch" >"$work/shirudo-build.log" 2>&1
llvm-objcopy-23 --update-section ".BTF=$BPF_BTF" "$work/program.o" "$work/vmlinux-btf.o"
"$CARGO_TARGET_DIR/debug/bpf-btf" "$work/vmlinux-btf.o" --kfunc bpf_strlen \
	file:f_flags,f_inode inode:i_ino >"$work/elf-kernel-types.rs"
cmp "$work/kernel-types.rs" "$work/elf-kernel-types.rs"

bpftool btf dump file "$example" >"$work/btf.log"
bpftool -j btf dump file "$example" >"$work/btf.json"
python3 testing/fixtures/rust-core/check_btf.py "$work/btf.json"
bpftool -j btf dump file "$work/program.o" >"$work/shirudo-btf.json"
python3 testing/fixtures/rust-core/check_btf.py "$work/shirudo-btf.json"
llvm-objdump-23 -dr "$example" >"$work/disassembly.log"
llvm-readelf-23 -S "$example" >"$work/sections.log"
grep -q "DATASEC '.ksyms'" "$work/btf.log"
grep -q "FUNC 'bpf_strlen'" "$work/btf.log"
grep -q "DATASEC '.maps'" "$work/btf.log"
grep -q 'call 0x1' "$work/disassembly.log"
grep -q 'call 0x5' "$work/disassembly.log"
grep -q '\.BTF.ext' "$work/sections.log"
llvm-readelf-23 -s "$work/program.o" >"$work/symbols.log"
if grep -q '__bpf_read_' "$work/symbols.log"; then
	printf 'shim accessors left in %s\n' "$work/program.o" >&2
	exit 1
fi

pins="/sys/fs/bpf/rust-core-e2e-$$"
maps="/sys/fs/bpf/rust-core-e2e-maps-$$"
if sudo test -e "$pins" || sudo test -e "$maps"; then
	printf 'pin paths already exist\n' >&2
	exit 1
fi
cleanup() { sudo rm -rf "$pins" "$maps" || :; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# shellcheck disable=SC2024 # The caller owns the log directory.
sudo bpftool -d prog loadall "$example" "$pins" >"$work/plain-load.log" 2>&1
grep -q '<field_exists>.*struct file.f_flags' "$work/plain-load.log"
grep -q '<byte_off>.*struct inode.i_ino' "$work/plain-load.log"
sudo rm -r "$pins"
# shellcheck disable=SC2024 # The caller owns the log directory.
sudo bpftool -d prog loadall "$work/program.o" "$pins" pinmaps "$maps" autoattach \
	>"$work/portability.log" 2>&1
grep -q 'struct inode.i_ino' "$work/portability.log"
python3 - "$work/portability.log" <<'PYTHON'
import re, sys
with open(sys.argv[1]) as f:
    text = f.read()
pattern = r"struct inode\.i_ino \([^\n]*@ offset (\d+)\)\n[^\n]*matching candidate[^\n]*struct inode\.i_ino \([^\n]*@ offset (\d+)\)"
pairs = re.findall(pattern, text)
assert any(a != b for a, b in pairs), pairs
PYTHON
fallocate -l 1234567 "$work/probe-file"
stat -c '%i' "$work/probe-file" >"$work/inode"
# shellcheck disable=SC2024 # The caller owns the log directory.
sudo bpftool -j map lookup pinned "$maps/seen" key hex 00 00 00 00 >"$work/map.json"
python3 - "$work/inode" "$work/map.json" <<'PYTHON'
import json, sys
with open(sys.argv[1]) as f:
    inode = int(f.read())
with open(sys.argv[2]) as f:
    value = json.load(f)["formatted"]["value"]
assert value == inode, (value, inode)
PYTHON
cleanup
trap - EXIT HUP INT TERM
if [ "$mode" = --host-only ]; then exit 0; fi

: "${TEST_VM_RUST_OBJECTS:?set TEST_VM_RUST_OBJECTS to the existing fixture objects}"
mkdir -p "$work/objects/decoders"
for name in af-alg rust-noatime rust-userns-unshare-counter rust-fentry-fexit; do
	cp "$TEST_VM_RUST_OBJECTS/$name.bpf.o" "$work/objects/"
done
cp "$TEST_VM_RUST_OBJECTS/decoders/userns_unshare.lua" "$work/objects/decoders/"
cp "$work/program.o" "$work/objects/rust-core-e2e.bpf.o"
bundle="$work/bundle"
private="$work/private"
vmwork="$work/vm"
env -u BPF_VMLINUX_H make -C testing test-vm-bundle VM_KERNEL_ARTIFACT_DIR="$KERNEL_DIR" \
	TEST_VM_BUNDLE_DIR="$bundle" TEST_VM_HOST_PRIVATE_DIR="$private" \
	TEST_VM_WORK_DIR="$vmwork" TEST_VM_RUST_OBJECTS="$work/objects" >"$work/bundle.log" 2>&1
keys="$private/operator-keys/keys"
"$work/shirudo-build" "$source" --experimental-rust-core \
	--vmlinux "$BPF_VMLINUX_H" \
	--rust-sysroot "$TEST_BPF_SYSROOT" --keys-dir "$keys" --name rust-core-e2e \
	-o "$bundle/fixtures/rust/rust-core-e2e.upatch" >"$work/sign.log" 2>&1
mkdir -p "$work/package"
cp "$source" "$work/package/program.bpf.rs"
ln -sfn "$PWD/vendor" "$work/package/vendor"
ln -sfn "$PWD/bpf" "$work/package/bpf"
cat >"$work/package/Beefile" <<'BEEFILE'
[package]
name = "rust-core-test"
description = "Rust CO-RE test"
license = "BSD-2-Clause"

[[upatches]]
source = "program.bpf.rs"
BEEFILE
(
	cd "$work"
	"$work/shirudo-build" bpm build package --version 1.0.0 \
		--experimental-rust-core --vmlinux "$BPF_VMLINUX_H" \
		--rust-sysroot "$TEST_BPF_SYSROOT" --keys-dir "$keys"
) >"$work/bpm-build.log" 2>&1
tar -xOf "$work/rust-core-test-1.0.0.bee" \
	rust-core-test-1.0.0/build-environment.json >"$work/build-environment.json"
python3 - "$work/build-environment.json" <<'PYTHON'
import json, sys
with open(sys.argv[1]) as f:
    tools = json.load(f)["rust_toolchain"]
assert all(tools.get(name) for name in (
    "rustc_version", "clang_version", "opt_version", "llvm_link_version", "llc_version"))
PYTHON
digest=$(./shirudo upatch info --json "$bundle/fixtures/rust/rust-core-e2e.upatch" |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')
tools/shirudo-build/shirudo-build --unload rust-core-e2e --payload-sha256 "$digest" \
	--keys-dir "$keys" -o "$bundle/fixtures/rust/rust-core-e2e.unload.upatch" >>"$work/sign.log" 2>&1
for name in basic sleep-count; do
	"$work/shirudo-build" "testing/fixtures/$name.bpf.rs" --experimental-rust-core \
		--vmlinux "$BPF_VMLINUX_H" --rust-sysroot "$TEST_BPF_SYSROOT" \
		--keys-dir "$keys" -o "$bundle/fixtures/rust/$name.upatch" >>"$work/sign.log" 2>&1
	digest=$(./shirudo upatch info --json "$bundle/fixtures/rust/$name.upatch" |
		python3 -c 'import json,sys; print(json.load(sys.stdin)["payload_sha256"])')
	tools/shirudo-build/shirudo-build --unload "$name" --payload-sha256 "$digest" \
		--keys-dir "$keys" -o "$bundle/fixtures/rust/$name.unload.upatch" >>"$work/sign.log" 2>&1
done
TEST_FILTER='^t3121-rust-upatches' make -C testing vm-test-upatch \
	VM_KERNEL_ARTIFACT_DIR="$KERNEL_DIR" TEST_VM_BUNDLE_DIR="$bundle" \
	TEST_VM_HOST_PRIVATE_DIR="$private" TEST_VM_WORK_DIR="$vmwork" \
	TEST_VM_RUST_OBJECTS="$work/objects" >"$work/guest-run.log" 2>&1
cat "$work/guest-run.log"

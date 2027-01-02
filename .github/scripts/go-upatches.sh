#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/scripts/go-upatches.sh -- test the Go path of shirudo build on
# a runner. testing/fixtures/go/run.sh builds the Go fixtures and the Go
# examples of upatches/ with the TinyGo that Makefile.version pins, and
# a guest of the staged test kernel loads them. t3024-go-build then
# tests the helper, built for the TinyGo stub, without leaving out a
# case, and t3132-go-upatches the signed Go examples on a target.
#
#   .github/scripts/go-upatches.sh
#
# Runs on x86-64 as a user with passwordless sudo, after tests.sh setup
# and with Go and rustup on PATH. TinyGo and bpftool come from their
# release pages. Ubuntu 24.04's bpftool is too old for BPF arenas. A new
# version of either needs a new digest here.

set -eu

TINYGO_SHA256=a8557e525b8b125b02ca52b6ece5ec3bd9bda8e6d9a04321a3b3a9c5c82bc8a8
BPFTOOL_VERSION=7.8.1
BPFTOOL_SHA256=112026bbdf48d0d00ccfc4926e59878d47943f97c197f959f110abe29c898ddc

cd "$(git rev-parse --show-toplevel)"

work=
cleanup() {
	sudo chown -R "$(id -u):$(id -g)" . || true
	[ -z "$work" ] || rm -rf "$work" || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d)

# fetch <url> <sha256> <directory>: unpack a release archive
fetch() {
	curl -fsSL --retry 3 -o "$work/archive" "$1"
	printf '%s  %s\n' "$2" "$work/archive" | sha256sum -c --quiet
	mkdir "$3"
	tar -C "$3" -xzf "$work/archive"
	rm "$work/archive"
}

# run_test <name> <command>...: run a test that may not skip a case
run_test() {
	name=$1
	shift
	status=0
	"$@" >"$work/log" 2>&1 || status=$?
	cat "$work/log"
	[ "$status" -eq 0 ] || exit "$status"
	if grep -q '# SKIP' "$work/log" ||
		! grep -Eq '^(\[test-vm\] test: )?ok ' "$work/log"; then
		echo "go-upatches: $name left out its cases" >&2
		exit 1
	fi
}

tinygo_version=$(sed -n 's/^SHIRUDO_TINYGO_VERSION ?= //p' Makefile.version)
fetch "https://github.com/tinygo-org/tinygo/releases/download/v$tinygo_version/tinygo$tinygo_version.linux-amd64.tar.gz" \
	"$TINYGO_SHA256" "$work/tinygo"
fetch "https://github.com/libbpf/bpftool/releases/download/v$BPFTOOL_VERSION/bpftool-v$BPFTOOL_VERSION-amd64.tar.gz" \
	"$BPFTOOL_SHA256" "$work/bpftool"
chmod 755 "$work/bpftool/bpftool"

# shellcheck source=/dev/null
. build/vm-toolchain.env
# install-clang.sh links clang into /usr/bin, and not llvm-link, opt or llc.
PATH=$work/bpftool:/usr/lib/llvm-23/bin:$PATH
export PATH
kernel=$PWD/artifacts/bpf-next-kernel-debs
export BPF_VMLINUX_BTF="$kernel/vmlinux.btf"

rustup toolchain install "$(make -s rust-version)" --profile minimal
make -j"$(nproc)"
make -f Makefile.shirudo bpf-rs-driver

mkdir "$work/objects"
TINYGO=$work/tinygo/tinygo/bin/tinygo KERNEL_DIR=$kernel \
	OBJECTS_DIR=$work/objects \
	testing/fixtures/go/run.sh

# The signed loader's maps count against the limit on locked memory.
sudo prlimit --pid "$$" --memlock=unlimited:unlimited
stub=$PWD/testing/fixtures/tinygo-stub
export SHIRUDO_TINYGO_PATH="$stub/tinygo" SHIRUDO_GO_PATH="$stub/go" \
	SHIRUDO_BPF_GO_BUILD_PATH="$PWD/vendor/bpf-rs/target/release/bpf-go-build"
rm -f tools/shirudo-build/compile.o
run_test t3024-go-build \
	make -C testing functional/upatch VM=0 TEST_FILTER='^t3024-go-build'

# As in tests.sh: sudo drops LD_LIBRARY_PATH and replaces PATH.
run_test t3132-go-upatches \
	sudo -E env PATH="$PATH" LD_LIBRARY_PATH="$LD_LIBRARY_PATH" \
	TEST_VM_TIMEOUT=900 TEST_VM_GO_OBJECTS="$work/objects" \
	make -C testing vm-test-upatch TEST_FILTER='^t3132-go-upatches'

#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3024 -- build and sign a Go upatch through --experimental-go, with
# shirudo build and from a Beefile with bpm build.
# The usage refusals run against any helper. The cases that run TinyGo
# and bpf-go-build need a helper built with the stubs of
# testing/fixtures/tinygo-stub and the driver cargo builds, as
# testing.rst shows:
#
#   SHIRUDO_TINYGO_PATH=$PWD/testing/fixtures/tinygo-stub/tinygo
#   SHIRUDO_GO_PATH=$PWD/testing/fixtures/tinygo-stub/go
#   SHIRUDO_BPF_GO_BUILD_PATH=$PWD/vendor/bpf-rs/target/release/bpf-go-build
#
# The test looks for these paths in the helper binary, not in the
# environment, and skips those cases when the helper holds other ones.
# The TinyGo stub hands the driver program.ll, a small module in the
# shape TinyGo writes for riscv64, so the driver, llc and the signing
# run as they do on a real build. The case of a missing TinyGo needs a
# helper built for /usr/bin/tinygo, the default, on a host without a
# TinyGo there, as CI's is.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHIRUDO_BUILD="$(pwd)/../tools/shirudo-build/shirudo-build"
export SHIRUDO_BUILD

[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHIRUDO_BUILD" ] ||
	test_skip_all "shirudo-build not built (make shirudo-build)"

repo=$(cd .. && pwd)
stub="$repo/testing/fixtures/tinygo-stub"
driver="$repo/vendor/bpf-rs/target/release/bpf-go-build"
pin=$(sed -n 's/^SHIRUDO_TINYGO_VERSION ?= //p' ../Makefile.version)

# Make bakes the tool paths into the helper, which runs no other.
built_with() {
	grep -qaF "$1" "$SHIRUDO_BUILD"
}

skip_reason=
if ! built_with "$stub/tinygo" || ! built_with "$stub/go"; then
	skip_reason="shirudo-build was not built with the TinyGo and Go of testing/fixtures/tinygo-stub"
elif ! built_with "$driver"; then
	skip_reason="shirudo-build was not built with vendor/bpf-rs/target/release/bpf-go-build"
elif [ ! -x "$driver" ]; then
	skip_reason="no vendor/bpf-rs/target/release/bpf-go-build (cargo build -p bpf-go)"
elif [ ! -r ../bpf/go/go.mod ]; then
	skip_reason="no Go library in bpf/go"
elif [ ! -e ../vendor/linux/vmlinux.h ]; then
	skip_reason="no vendor/linux/vmlinux.h"
fi

work=
trap '[ -z "$work" ] || rm -rf "$work" || true' EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d)
cat >"$work/probe.bpf.go" <<'EOF'
// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
package main

import "unsafe"

//go:section tp_btf/sched_process_exec
//export handle_exec
func handleExec(ctx unsafe.Pointer) int32 {
	return 0
}

func main() {}
EOF
cp "$work/probe.bpf.go" "$work/fail.bpf.go"
cp "$work/probe.bpf.go" "$work/killed.bpf.go"
cp "$work/probe.bpf.go" "$work/plain.go"
"$S" genkey --keys-dir "$work/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed (OpenSSL without ML-DSA?)"

expect_usage() {
	"$S" build "$@" && return 1
	[ "$?" -eq 2 ]
}

# A relative --vmlinux, which the helper hands the driver as an absolute
# path.
go_build() {
	"$S" build --experimental-go --keys-dir "$work/keys" \
		--vmlinux ../vendor/linux/vmlinux.h "$@"
}

info() {
	"$S" upatch info "$1" --json >"$work/info" &&
	grep -Eq '"payload_type" *: *"bpf"' "$work/info" &&
	grep -Eq '"signature_len" *: *[1-9]' "$work/info" &&
	grep -Eq "\"signed_name\" *: *\"$2\"" "$work/info"
}

# The helper hands TinyGo's version probe no environment, so the stub
# takes the version and the LLVM major to print from tinygo-stub.conf in
# the directory the build starts in.
go_build_as() {
	mkdir -p "$work/as" &&
	printf '%s\n' "$1" >"$work/as/tinygo-stub.conf" &&
	shift &&
	(cd "$work/as" &&
		"$repo/shirudo" build --experimental-go \
			--keys-dir "$work/keys" \
			--vmlinux "$repo/vendor/linux/vmlinux.h" "$@")
}

# The TinyGo stub lists in work-dirs the work directory of every build
# of the case that reaches it. Other Go builds on the host have their
# own /tmp/shirudo-go-*, which this test must not count.
no_work_dir_left() {
	test -s "$work/work-dirs" &&
	while IFS= read -r dir; do
		if [ -e "$dir" ]; then
			printf 'left behind: %s\n' "$dir" >&2
			return 1
		fi
	done <"$work/work-dirs"
}

build_case() {
	if [ -n "$skip_reason" ]; then
		TAP_COUNT=$((TAP_COUNT + 1))
		printf 'ok %d - %s # SKIP %s\n' "$TAP_COUNT" "$1" "$skip_reason"
	else
		test_expect_success "$1" "rm -f \"\$work/work-dirs\" && $2"
	fi
}

test_expect_success 'a .bpf.go input requires --experimental-go' '
	expect_usage "$work/probe.bpf.go" >"$work/error" 2>&1 &&
	grep -Fq "a .bpf.go input requires --experimental-go" "$work/error" &&
	test ! -e "$work/probe.bpf.upatch"
'

test_expect_success '--experimental-go requires a .bpf.go input' '
	expect_usage fixtures/basic.bpf.c --experimental-go \
		>"$work/error" 2>&1 &&
	grep -Fq -- "--experimental-go requires a .bpf.go input" "$work/error" &&
	expect_usage "$work/plain.go" --experimental-go >"$work/error" 2>&1 &&
	grep -Fq -- "--experimental-go requires a .bpf.go input" "$work/error"
'

test_expect_success 'a plain .go input is refused' '
	expect_usage "$work/plain.go" --keys-dir "$work/keys" \
		>"$work/error" 2>&1 &&
	grep -Fq "input must be .bpf.c, .bpf.rs, .bpf.go, .bpf.o or .jar" \
		"$work/error"
'

test_expect_success 'a .bpf.go input refuses the C and Rust options' '
	expect_usage "$work/probe.bpf.go" --experimental-go \
		--extra-cflags -O2 >"$work/error" 2>&1 &&
	grep -Fq -- "--extra-cflags applies to C source" "$work/error" &&
	expect_usage "$work/probe.bpf.go" --experimental-go \
		--rust-sysroot "$work" >"$work/error" 2>&1 &&
	grep -Fq -- "--rust-sysroot requires a .bpf.rs input" "$work/error" &&
	expect_usage "$work/probe.bpf.go" --experimental-go \
		--experimental-rust-core >"$work/error" 2>&1 &&
	grep -Fq -- "--experimental-rust-core requires a .bpf.rs input" \
		"$work/error"
'

test_expect_success 'a .bpf.go input refuses the config options' '
	expect_usage "$work/probe.bpf.go" --experimental-go \
		--config-base base --config-map slots --config-key 0 \
		>"$work/error" 2>&1 &&
	grep -Fq -- "--config-base does not go with a .bpf.go input" \
		"$work/error" &&
	test ! -e "$work/probe.bpf.upatch"
'

mkdir -p "$work/pkg/src"
ln -s "$repo/vendor" "$work/pkg/vendor"
ln -s "$repo/bpf" "$work/pkg/bpf"
cp "$work/probe.bpf.go" "$work/pkg/src/"
touch "$work/pkg/other.bpf.o"
cat >"$work/pkg/Beefile" <<'TOML'
[package]
name = "go-test"
description = "Go package"
license = "BSD-2-Clause"

[[upatches]]
source = "src/probe.bpf.go"
TOML
sed 's,src/probe.bpf.go,other.bpf.o,' "$work/pkg/Beefile" >"$work/pkg/NoGo"
cp "$work/pkg/Beefile" "$work/pkg/GoConfig"
cat >>"$work/pkg/GoConfig" <<'TOML'

[upatches.config]
base = "base"
map = "slots"
key = 0
TOML

bpm_build() (
	cd "$work" && "$repo/shirudo" bpm build pkg --keys-dir keys \
		--vmlinux "$repo/vendor/linux/vmlinux.h" "$@"
)

expect_bpm_usage() {
	bpm_build "$@" && return 1
	[ "$?" -eq 2 ]
}

test_expect_success 'bpm build takes a .bpf.go source only with --experimental-go' '
	expect_bpm_usage --version 2.0.0 >"$work/error" 2>&1 &&
	grep -Fq "a .bpf.go input requires --experimental-go" "$work/error" &&
	expect_bpm_usage --version 2.0.0 --file pkg/NoGo --experimental-go \
		>"$work/error" 2>&1 &&
	grep -Fq -- "--experimental-go requires a .bpf.go input" "$work/error" &&
	test ! -e "$work/go-test-2.0.0.bee"
'

test_expect_success 'bpm build refuses a config upatch written in Go' '
	! bpm_build --version 2.0.0 --file pkg/GoConfig --experimental-go \
		>"$work/error" 2>&1 &&
	grep -Fq "src/probe.bpf.go: a config upatch is written in C" \
		"$work/error" &&
	test ! -e "$work/go-test-2.0.0.bee"
'

if built_with /usr/bin/tinygo && [ ! -e /usr/bin/tinygo ] &&
   [ -e ../vendor/linux/vmlinux.h ]; then
	test_expect_success 'a missing TinyGo names the release and the variable for its path' '
		! go_build "$work/probe.bpf.go" >"$work/error" 2>&1 &&
		grep -Fq "cannot execute TinyGo $pin at /usr/bin/tinygo: " \
			"$work/error" &&
		grep -Fq "SHIRUDO_TINYGO_PATH" "$work/error" &&
		test ! -e "$work/probe.bpf.upatch"
	'
fi

build_case 'a Go source becomes a signed BPF upatch beside it' '
	go_build "$work/probe.bpf.go" &&
	info "$work/probe.bpf.upatch" probe &&
	test ! -e "$work/probe.bpf.o" &&
	no_work_dir_left
'

build_case 'a Go build keeps its object and takes a name and an output' '
	go_build "$work/probe.bpf.go" --name explicit \
		-o "$work/explicit.upatch" --emit-artifacts &&
	info "$work/explicit.upatch" explicit &&
	test -s "$work/explicit.o" &&
	no_work_dir_left
'

build_case 'two builds of a Go source give the same object' '
	go_build "$work/probe.bpf.go" -o "$work/first.upatch" \
		--emit-artifacts &&
	go_build "$work/probe.bpf.go" -o "$work/second.upatch" \
		--emit-artifacts &&
	cmp "$work/first.o" "$work/second.o" &&
	no_work_dir_left
'

build_case 'a Beefile packages a Go source and its unload' '
	bpm_build --version 1.0.0 --experimental-go 2>"$work/error" &&
	! grep -Fq "no member uses --vmlinux" "$work/error" &&
	tar -xOf "$work/go-test-1.0.0.bee" \
		go-test-1.0.0/upatches/probe.upatch >"$work/member.upatch" &&
	tar -xOf "$work/go-test-1.0.0.bee" \
		go-test-1.0.0/upatches/probe.unload.upatch \
		>"$work/member.unload.upatch" &&
	info "$work/member.upatch" probe &&
	payload=$(sed -n "s/.*\"payload_sha256\" *: *\"\([0-9a-f]*\)\".*/\1/p" \
		"$work/info") &&
	test -n "$payload" &&
	"$S" upatch info "$work/member.unload.upatch" --json |
		grep -Eq "\"unload_payload_sha256\" *: *\"$payload\"" &&
	mv "$work/pkg/src/work-dirs" "$work/work-dirs" &&
	no_work_dir_left
'

build_case 'a TinyGo of another version is refused' '
	! go_build_as version=0.44.0 "$work/probe.bpf.go" \
		-o "$work/older.upatch" >"$work/error" 2>&1 &&
	grep -Fq "is TinyGo 0.44.0, and the helper runs only TinyGo $pin" \
		"$work/error" &&
	! go_build_as "version=${pin}1" "$work/probe.bpf.go" \
		-o "$work/longer.upatch" >"$work/error" 2>&1 &&
	grep -Fq "is TinyGo ${pin}1, and the helper runs only TinyGo $pin" \
		"$work/error" &&
	test ! -e "$work/older.upatch" &&
	test ! -e "$work/longer.upatch" &&
	test ! -e "$work/work-dirs"
'

build_case 'a TinyGo with a newer LLVM than llc is refused' '
	! go_build_as llvm=999 "$work/probe.bpf.go" \
		-o "$work/newer.upatch" >"$work/error" 2>&1 &&
	grep -Fq "tinygo uses LLVM 999, newer than LLVM " "$work/error" &&
	test ! -e "$work/newer.upatch" &&
	test ! -e "$work/work-dirs"
'

build_case 'a failing TinyGo leaves no upatch and no work directory' '
	! go_build "$work/fail.bpf.go" --emit-artifacts >"$work/error" 2>&1 &&
	grep -Fq "tinygo: fail.bpf.go does not compile" "$work/error" &&
	grep -Fq "$driver exited with status 1" "$work/error" &&
	test ! -e "$work/fail.bpf.upatch" &&
	test ! -e "$work/fail.bpf.o" &&
	no_work_dir_left
'

# The stub kills the driver, which leaves mod/, tmp/ and target.json in
# the work directory, and runs on as the TinyGo that outlives the
# driver: it writes in the work directory once more, later than a helper
# that does not wait for it removes the directory, and creates
# killed.done last.
build_case 'a killed driver leaves no upatch and no work directory' '
	! go_build "$work/killed.bpf.go" >"$work/error" 2>&1 &&
	grep -Fq "$driver killed by signal 9" "$work/error" &&
	! grep -Fq "cannot remove the Go work directory" "$work/error" &&
	test -e "$work/killed.done" &&
	test ! -e "$work/killed.bpf.upatch" &&
	no_work_dir_left
'

test_done

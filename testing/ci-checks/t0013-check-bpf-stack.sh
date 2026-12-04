#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# shellcheck disable=SC2016,SC2034,SC2329 # test_expect_success evaluates the body.
#
# t0013 -- .github/scripts/check-bpf-stack.py: a program whose chain of
# BPF-to-BPF calls passes 512 bytes fails the check and is named with its
# chain, while one at the limit passes; a callback's frame counts on top of
# its caller's, a kfunc call adds none, every frame costs 32 bytes at
# least, and --limit moves the bound; on objects built here, on the
# tree's BPF objects when they are built, and on kernel-obs.

cd "$(dirname "$0")/.." || exit 1
# shellcheck source=testing/test-lib.sh
. ./test-lib.sh
ROOT=$(cd .. && pwd)
S=$ROOT/.github/scripts/check-bpf-stack.py
CLANG=${CLANG:-clang}
command -v python3 >/dev/null 2>&1 || test_skip_all "python3 not installed"
command -v "$CLANG" >/dev/null 2>&1 || test_skip_all "$CLANG not installed"
# install-clang.sh links clang into /usr/bin but not llvm-objdump, which
# stays beside the clang it came with.
if [ -z "${LLVM_OBJDUMP:-}" ]; then
	LLVM_OBJDUMP=llvm-objdump
	command -v "$LLVM_OBJDUMP" >/dev/null 2>&1 ||
		LLVM_OBJDUMP=$(dirname "$(readlink -f "$(command -v "$CLANG")")")/llvm-objdump
fi
export LLVM_OBJDUMP
command -v "$LLVM_OBJDUMP" >/dev/null 2>&1 ||
	test_skip_all "$LLVM_OBJDUMP not installed"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
printf 'int x;\n' >"$W/probe.c"
"$CLANG" -target bpf -c "$W/probe.c" -o "$W/probe.o" 2>/dev/null ||
	test_skip_all "$CLANG cannot build for the BPF target"

# A function whose frame reaches exactly <bytes> below r10, a power of
# two: an index known only at run time keeps the whole buffer.
cat >"$W/stack.h" <<'EOF'
#define SEC(name) __attribute__((section(name), used))
#define FRAME(fn, bytes, next)						\
	static __attribute__((noinline)) int fn(int i)			\
	{								\
		volatile char frame[bytes];				\
		frame[i & (bytes - 1)] = i;				\
		return frame[(i + 1) & (bytes - 1)] + next;		\
	}
char _license[] SEC("license") = "GPL";
EOF

# build <name> <C source>: an object of the given source with stack.h.
build() {
	printf '#include "stack.h"\n%s\n' "$2" >"$W/$1.c" &&
	"$CLANG" -target bpf -mcpu=v4 -O2 -I"$W" -c "$W/$1.c" -o "$W/$1.o"
}

test_expect_success 'a chain of calls past 512 bytes fails with its chain' '
	build over "FRAME(c, 256, 0) FRAME(b, 128, c(i)) FRAME(a, 128, b(i))
		SEC(\"tc\") int prog(void *ctx) { return a(*(int *)ctx); }" &&
	! python3 "$S" "$W/over.o" >"$W/out" &&
	grep -Fx "$W/over.o: tc prog: 544 bytes (prog -> a -> b -> c) over 512" "$W/out"
'

test_expect_success 'a chain of exactly 512 bytes passes' '
	build fits "FRAME(d, 256, 0) FRAME(c, 128, d(i)) FRAME(b, 64, c(i)) FRAME(a, 32, b(i))
		SEC(\"tc\") int prog(void *ctx) { return a(*(int *)ctx); }" &&
	python3 "$S" "$W/fits.o" >"$W/out" && [ ! -s "$W/out" ] &&
	python3 "$S" --all "$W/fits.o" | grep -Fx "$W/fits.o: tc prog: 512 bytes (prog -> a -> b -> c -> d)"
'

test_expect_success 'the deeper of two calls counts' '
	build branch "FRAME(deep, 256, 0) FRAME(shallow, 32, 0)
		SEC(\"tc\") int prog(void *ctx) { return shallow(*(int *)ctx) + deep(*(int *)ctx); }" &&
	python3 "$S" --all "$W/branch.o" | grep -Fx "$W/branch.o: tc prog: 288 bytes (prog -> deep)"
'

test_expect_success 'a callback counts on top of its caller' '
	build callback "extern long bpf_loop(unsigned int n, void *fn, void *ctx,
			unsigned long flags) __attribute__((weak));
		static long cb(unsigned int i, void *ctx)
		{
			volatile char b[256];
			__builtin_memset((char *)b, i, sizeof(b));
			return b[i & 255];
		}
		SEC(\"tc\") int prog(void *ctx) { return bpf_loop(4, cb, 0, 0); }" &&
	python3 "$S" --all "$W/callback.o" | grep -Fx "$W/callback.o: tc prog: 288 bytes (prog -> cb)"
'

test_expect_success 'a kfunc call adds no frame' '
	build kfunc "extern int bpf_kfunc_probe(int x) __attribute__((weak, section(\".ksyms\")));
		SEC(\"tc\") int prog(void *ctx) { return bpf_kfunc_probe(1); }" &&
	python3 "$S" --all "$W/kfunc.o" | grep -Fx "$W/kfunc.o: tc prog: 32 bytes (prog)"
'

test_expect_success '--limit moves the bound' '
	build fits "FRAME(d, 256, 0) FRAME(c, 128, d(i)) FRAME(b, 64, c(i)) FRAME(a, 32, b(i))
		SEC(\"tc\") int prog(void *ctx) { return a(*(int *)ctx); }" &&
	! python3 "$S" --limit 256 "$W/fits.o" >"$W/out" &&
	grep -F "512 bytes (prog -> a -> b -> c -> d) over 256" "$W/out"
'

test_expect_success 'an object llvm-objdump cannot read is wrong usage' '
	printf "not an object\n" >"$W/bad.o" &&
	{ python3 "$S" "$W/bad.o" 2>/dev/null; [ $? -eq 2 ]; }
'

if [ "${SHIRUDO_SKIP_TREE_CHECKS:-0}" != 1 ]; then
	OBJS=$(ls "$ROOT"/bpf/*.bpf.o 2>/dev/null || :)
	if [ -n "$OBJS" ]; then
		test_expect_success 'the tree'"'"'s BPF objects fit' '
			python3 "$S" $OBJS
		'
	fi
	# kernel-obs has the deepest stacks of the upatches shipped in the
	# tree; it builds against the vmlinux.h the build generated.
	if [ -s "$ROOT/vendor/linux/vmlinux.h" ]; then
		test_expect_success 'kernel-obs fits' '
			cd "$ROOT/upatches/kernel-obs" &&
			"$CLANG" -target bpf -mcpu=v4 -fno-jump-tables -O2 -g \
				-I"$ROOT/include" -I"$ROOT/bpf/lib" \
				-I"$ROOT/vendor/linux" -I"$ROOT/vendor/libbpf" \
				-I"$ROOT/vendor/libbpf/include/uapi" \
				-c kernel-obs.bpf.c -o "$W/kernel-obs.bpf.o" &&
			python3 "$S" "$W/kernel-obs.bpf.o"
		'
	fi
fi

test_done

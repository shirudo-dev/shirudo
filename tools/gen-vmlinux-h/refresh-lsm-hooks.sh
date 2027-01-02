#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Refresh the fallback LSM hook table and vmlinux.h from one BTF file.

set -eu

cd "$(git rev-parse --show-toplevel)"
btf=${1:?pass the BTF file used for vmlinux.h}
case $btf in
/*) ;;
*) btf="$PWD/$btf" ;;
esac

make config
make -f Makefile.shirudo PROFILE=operator CONFIG_MK=config.mk \
	tools/gen-vmlinux-h/gen-vmlinux-h
mkdir -p vendor/linux build
tools/gen-vmlinux-h/gen-vmlinux-h "$btf" > vendor/linux/vmlinux.h.tmp
tools/gen-vmlinux-h/gen-vmlinux-h --lsm-hooks "$btf" > build/vmlinux-lsm-hooks.txt.tmp
mv vendor/linux/vmlinux.h.tmp vendor/linux/vmlinux.h
mv build/vmlinux-lsm-hooks.txt.tmp build/vmlinux-lsm-hooks.txt
cp build/vmlinux-lsm-hooks.txt vendor/bpf-rs/bpf-progs/src/lsm-hooks.txt
printf '%s\n' "$btf" > vendor/linux/.vmlinux-btf-source

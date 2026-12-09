/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * execv of clang -target bpf for .bpf.c -> .bpf.o.
 */

#ifndef SHIRUDO_BUILD_COMPILE_H
#define SHIRUDO_BUILD_COMPILE_H

/*
 * The directory of shirudo's BPF library that source compiles against,
 * into dir, PATH_MAX bytes: bpf/lib of the checkout the source or the
 * current directory lies in, else the installed one. source may be NULL.
 * -ENOENT without any.
 */
int build_bpf_lib_dir(const char *source, char *dir);

int build_compile(const char *source, const char *output,
		  const char *vmlinux_h,
		  const char *extra_cflags);

#endif /* SHIRUDO_BUILD_COMPILE_H */

/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Operator-side compilation of BPF sources.
 */

#ifndef SHIRUDO_BUILD_COMPILE_H
#define SHIRUDO_BUILD_COMPILE_H

#include <limits.h>

struct build_rust_toolchain {
	char rustc[PATH_MAX];
	char sysroot[PATH_MAX];
	char *rustc_version;
	char *llc_version;
};

int build_compile(const char *source, const char *output,
		  const char *vmlinux_h,
		  const char *extra_cflags);

int build_find_rust(struct build_rust_toolchain *toolchain, const char *sysroot);
int build_core_versions(char **clang, char **opt, char **link);
int build_compile_rust(const char *source, const char *output,
		       const struct build_rust_toolchain *toolchain);

int build_compile_rust_core(const char *source, const char *output,
			    const char *rustc, const char *sysroot,
			    const char *vmlinux_h);

int build_compile_go(const char *source, const char *output,
		     const char *vmlinux_h);

#endif /* SHIRUDO_BUILD_COMPILE_H */

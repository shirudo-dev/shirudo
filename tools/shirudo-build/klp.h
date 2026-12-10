/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The livepatch modules of a klp upatch: checked, signed with the klp key
 * and laid out as its KLPM section.
 */

#ifndef SHIRUDO_BUILD_KLP_H
#define SHIRUDO_BUILD_KLP_H

#include <shirudo/misc.h>

#include "util/kmod.h"

/* A livepatch module and the kernel it is built for. */
struct klp_input {
	const char	*module;	/* the .ko klp-build wrote, unsigned */
	const char	*kernel;	/* that kernel's vmlinux, or its notes */
};

/*
 * The KLPM section of the modules, in the order given, each signed with
 * the klp key and certificate: 0, or -errno with what was wrong logged.
 * Every module is a livepatch module of one name, which comes back in
 * module_name, for its own kernel. Free *section with xfree(*section,
 * *len).
 */
int klp_section_build(const struct klp_input *in, __u32 n,
		      const char *klp_key, const char *klp_cert,
		      __u8 **section, __u32 *len,
		      char module_name[KMOD_NAME_MAX + 1]);

#endif /* SHIRUDO_BUILD_KLP_H */

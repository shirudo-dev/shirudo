// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * `shirudo backend`: dispatch to the operator-only shirudo-backend
 * helper, the client of the example backend's services.
 */

#include "builtin.h"

#ifndef LIBEXEC_DIR
#define LIBEXEC_DIR	"/usr/local/libexec/shirudo"
#endif

static const struct helper backend_helper = {
	.name	   = "shirudo-backend",
	.env	   = "SHIRUDO_BACKEND",
	.installed = LIBEXEC_DIR "/shirudo-backend",
};

/* The helper prints the help and the lists completion reads. */
int cmd_backend(int argc, const char **argv)
{
	return helper_exec(&backend_helper, "backend", argv);
}

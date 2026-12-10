/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Subcommand entry points dispatched from shirudo.c.
 */

#ifndef SHIRUDO_BUILTIN_H
#define SHIRUDO_BUILTIN_H

#include <stdbool.h>

/*
 * The status of a command that caught SIGINT and cleaned up. main() then
 * ends the process by the signal: a shell stops a script for a command
 * that SIGINT ended, and goes on after one that exited.
 */
#define EXIT_INTERRUPTED	130

/* Operator-side. */
int cmd_genkey(int argc, const char **argv);
int cmd_build(int argc, const char **argv);
int cmd_backend(int argc, const char **argv);

/*
 * A helper of the operator package: the name PATH is searched for, the
 * variable that names another one, and where a package installs it.
 */
struct helper {
	const char	*name;
	const char	*env;
	const char	*installed;
};

/*
 * Whether the helper is there, and the one exec site, which returns
 * only on failure.
 */
bool helper_available(const struct helper *h);
int helper_exec(const struct helper *h, const char *label, const char **argv);
/*
 * Run the helper with words, up to their NULL, and then the argc
 * arguments at argv: the operator half of a command shirudo dispatches.
 */
int helper_forward(const struct helper *h, const char *label,
		   const char *const words[], int argc, const char **argv);

/* The same of shirudo-build. */
bool build_available(void);
int build_exec(const char *label, const char **argv);
int build_forward(const char *label, const char *const words[], int argc,
		  const char **argv);

/* Target-side. */
int cmd_init(int argc, const char **argv);
int cmd_upatch(int argc, const char **argv);
int cmd_bpm(int argc, const char **argv);

/* Either-side. */
int cmd_status(int argc, const char **argv);
int cmd_attest(int argc, const char **argv);
int cmd_version(int argc, const char **argv);
int cmd_keys(int argc, const char **argv);
int cmd_config(int argc, const char **argv);
int cmd_image(int argc, const char **argv);

#endif /* SHIRUDO_BUILTIN_H */

/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The subcommands of shirudo-backend, each called with its own name
 * first in argv.
 */

#ifndef SHIRUDO_BACKEND_H
#define SHIRUDO_BACKEND_H

#include <stdbool.h>

/* The tree service: trees, groups of nodes and the nodes in them. */
int backend_tree(int argc, const char **argv);
int backend_group(int argc, const char **argv);
int backend_node(int argc, const char **argv);
int backend_build(int argc, const char **argv);
int backend_machine(int argc, const char **argv);
int backend_aws_account(int argc, const char **argv);

/* The tree service's tenant tokens, which the nodes of a tenant send. */
int backend_tenant(int argc, const char **argv);

/* The upatch service: the catalog of upatches and the trees it publishes. */
int backend_upatch(int argc, const char **argv);
int backend_publication(int argc, const char **argv);

/* The SBOM service: the SBOM of each image and what a scan found in it. */
int backend_sbom(int argc, const char **argv);

/* The key of an operator who signs their own tokens. */
int backend_issuer(int argc, const char **argv);

/* Tokens of that key, checked with the services and kept in the session. */
int backend_login(int argc, const char **argv);

struct session;
struct session_entry;

/* Whether the token of entry has expired or is about to. */
bool backend_session_stale(const struct session_entry *entry);

/*
 * Get the tokens that follow those of the session from its identity
 * provider, without asking the user, and write the session. 0;
 * -ENOKEY, unreported, for a session that has nothing to ask with or a
 * provider that takes it no longer; any other negative errno once
 * reported under command.
 */
int backend_session_refresh(const char *command, struct session *session);
int backend_status(int argc, const char **argv);
int backend_logout(int argc, const char **argv);

#endif /* SHIRUDO_BACKEND_H */

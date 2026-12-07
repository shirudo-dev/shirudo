/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The subcommands of shirudo-backend, each called with its own name
 * first in argv.
 */

#ifndef SHIRUDO_BACKEND_H
#define SHIRUDO_BACKEND_H

/* The tree service: trees, groups of nodes and the nodes in them. */
int backend_tree(int argc, const char **argv);
int backend_group(int argc, const char **argv);
int backend_node(int argc, const char **argv);

/* The upatch service: the catalog of upatches and the trees it publishes. */
int backend_upatch(int argc, const char **argv);
int backend_publication(int argc, const char **argv);

/* The key of an operator who signs their own tokens. */
int backend_issuer(int argc, const char **argv);

/* Tokens of that key, checked with the services and kept in the session. */
int backend_login(int argc, const char **argv);
int backend_status(int argc, const char **argv);
int backend_logout(int argc, const char **argv);

#endif /* SHIRUDO_BACKEND_H */

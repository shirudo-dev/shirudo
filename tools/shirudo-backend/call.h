/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * One call of a backend service's API: the options every command takes
 * for it, the request, and the reply on standard output.
 */

#ifndef SHIRUDO_BACKEND_CALL_H
#define SHIRUDO_BACKEND_CALL_H

#include <stdbool.h>
#include <stddef.h>

#include "util/options.h"

/* The longest path with its query string. */
#define CALL_PATH_MAX	1024u

/* Where the service is and what the call shows it. */
struct call_service {
	const char	*url;
	const char	*token_file;
	const char	*ca_file;
};

/* The options of every command, first in its table. */
enum call_opt {
	CALL_SERVICE,
	CALL_CA,
	CALL_TOKEN_FILE,
	CALL_OPTS_END,
};

/* The options of a call without a token, and of one with. */
#define CALL_ANONYMOUS_OPTS						\
	[CALL_SERVICE] = { "--service", 0, 0, "<url>",			\
		"the service to call, https://<host>[:<port>]" },	\
	[CALL_CA] = { "--ca", 0, 0, "<path>",				\
		"a PEM certificate to trust besides the system's" }
#define CALL_OPTS							\
	CALL_ANONYMOUS_OPTS,						\
	[CALL_TOKEN_FILE] = { "--token-file", 0, 0, "<path>",		\
		"the file that holds the operator's token" }

/* Takes the value of one of the options above; false for another option. */
bool call_option(struct call_service *service, const struct opt_parser *p,
		 int opt);

/* body is NULL for a call without one; anonymous sends no token. */
struct call_request {
	const char	*method;
	const char	*path;
	const char	*body;
	size_t		len;
	bool		anonymous;
};

/*
 * Make the call and print the reply of a status 200 on standard output.
 * The command's exit status: 0, 1 with a message for a refusal or a
 * service that did not answer, EXIT_USAGE for a --service or a
 * --token-file that is missing.
 */
int call_run(const struct opt_parser *p, const struct call_service *service,
	     const struct call_request *request);

#endif /* SHIRUDO_BACKEND_CALL_H */

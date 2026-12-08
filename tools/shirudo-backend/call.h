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

/*
 * Where the service is and what the call shows it. tenant is the
 * tenant a call under a session of an identity provider acts in, which
 * goes in the Shirudo-Tenant header, or NULL for none.
 */
struct call_service {
	const char	*url;
	const char	*token_file;
	const char	*ca_file;
	const char	*tenant;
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
		"the service to call, https://<host>[:<port>], or tree, upatch or sbom for that service of the session" }, \
	[CALL_CA] = { "--ca", 0, 0, "<path>",				\
		"a PEM certificate to trust besides the system's" }
#define CALL_OPTS							\
	CALL_ANONYMOUS_OPTS,						\
	[CALL_TOKEN_FILE] = { "--token-file", 0, 0, "<path>",		\
		"the file that holds the operator's token, in place of the session's" }

/* Takes the value of one of the options above; false for another option. */
bool call_option(struct call_service *service, const struct opt_parser *p,
		 int opt);

struct http_reply;

/*
 * body is NULL for a call without one; anonymous sends no token; slow
 * is a call the service publishes for before it answers, which gets
 * CALL_SLOW_SECONDS in place of the 30 seconds of any other.
 */
struct call_request {
	const char	*method;
	const char	*path;
	const char	*body;
	size_t		len;
	bool		anonymous;
	bool		slow;
	/*
	 * Takes the service's reply, whatever its status, in place of
	 * standard output and gives the command's exit status.
	 */
	int		(*take)(const struct opt_parser *p,
				const struct http_reply *reply, void *arg);
	void		*arg;
};

#define CALL_SLOW_SECONDS	300u

/*
 * Whether name can stand in a path as it is: letters, digits and the
 * marks no URL escapes. The service checks the form of each kind.
 */
bool call_name_valid(const char *name);

/* The most values a command takes of one option. */
#define CALL_VALUES_MAX	32u

/* The values of an option that is given once for each. */
struct call_values {
	const char	*value[CALL_VALUES_MAX];
	size_t		n;
};

struct json_emit;

/*
 * Takes the value the parser is at, max of them at most, which is no
 * more than CALL_VALUES_MAX. False once the option is given too often,
 * after saying so.
 */
bool call_values_add(const struct opt_parser *p, struct call_values *values,
		     size_t max);

/* Writes the values as an array under member, and nothing for none. */
void call_values_emit(struct json_emit *e, const char *member,
		      const struct call_values *values);

/* The options of a list call, after those of every call. */
enum call_list_opt {
	CALL_AFTER = CALL_OPTS_END,
	CALL_LIMIT,
	CALL_LIST_OPTS_END,
};

#define CALL_LIST_OPTS							\
	CALL_OPTS,							\
	[CALL_AFTER] = { "--after", 0, 0, "<name>",			\
		"answer with the entries after this one" },		\
	[CALL_LIMIT] = { "--limit", 0, 0, "<n>",			\
		"answer with at most this many entries, 1 to 9999" }

/* The largest body a command sends. */
#define CALL_BODY_MAX	(20u * 1024u)

/* What a command with one name for an argument is called with. */
struct call_words {
	const char		*command;	/* "backend tree get" */
	const struct help	*help;
	const char		*method;
	const char		*collection;	/* "/v1/trees" */
	const char		*what;		/* "<tree-id>" */
	bool			slow;
	/* A list's --after is <name>/<version>, as its "next" is. */
	bool			after_version;
};

/*
 * A GET or a DELETE of collection/<name>: the options of every call and
 * one name. argv starts at the first word after the command's own.
 */
int call_named(const struct call_words *words, int argc, const char **argv);

/* A GET of collection, with --after and --limit in its query string. */
int call_list(const struct call_words *words, int argc, const char **argv);

/*
 * The path collection/<name> into path, of CALL_PATH_MAX bytes. False,
 * reported, for a name that cannot stand in a path.
 */
bool call_path(const struct opt_parser *p, char *path, const char *collection,
	       const char *what, const char *name);

/*
 * Make the call under token, or without one for NULL, and leave the
 * service's reply, whatever its status, for the caller to free with
 * http_reply_free(). 0, or a negative errno once reported under
 * command for a service that gave no reply.
 */
int call_exchange(const char *command, const struct call_service *service,
		  const char *token, const struct call_request *request,
		  struct http_reply *reply);

/* Report a reply of another status than 200 under command. */
void call_refused(const char *command, const struct http_reply *reply);

/*
 * Make the call and print the reply of a status 200 on standard output.
 * Without --service, or with the name of a service for it, the call
 * goes to that service of the session of `shirudo backend login`,
 * under the session's token and CA unless the options give others; a
 * token of the session goes nowhere else. The command's exit status:
 * 0, 1 with a message for a refusal, a service that did not answer or
 * a session that cannot serve the call, EXIT_USAGE for a --service or
 * a --token-file that is missing.
 */
int call_run(const struct opt_parser *p, const struct call_service *service,
	     const struct call_request *request);

#endif /* SHIRUDO_BACKEND_CALL_H */

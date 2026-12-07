/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The session `shirudo backend login` keeps for the user who ran it:
 * where the services are, a token for each, and what login needs to
 * get the next ones. One file that only that user reads.
 */

#ifndef SHIRUDO_BACKEND_SESSION_H
#define SHIRUDO_BACKEND_SESSION_H

#include <limits.h>

#include <shirudo/compiler.h>
#include <shirudo/types.h>

#include "issuer.h"

enum session_service {
	SESSION_TREE,
	SESSION_UPATCH,
	SESSION_SBOM,
	SESSION_SERVICES,
};

#define SESSION_TEXT_SIZE	256u
#define SESSION_URL_SIZE	512u

/* A service of the session; url is empty for one login did not name. */
struct session_entry {
	char	url[SESSION_URL_SIZE];
	char	ca[PATH_MAX];		/* empty for none */
	char	audience[SESSION_TEXT_SIZE];
	char	token[ISSUER_TOKEN_SIZE] __sensitive;
	__u64	expires;		/* seconds since the epoch */
};

/* How login got the tokens, and gets the next ones. */
enum session_method {
	SESSION_KEY,	/* signs them with the key of the user's own issuer */
	SESSION_DEVICE,	/* asks an identity provider, which asks the user */
};

struct session {
	enum session_method	method;
	char			issuer[SESSION_URL_SIZE];
	char			tenant[SESSION_TEXT_SIZE];
	char			operator[SESSION_TEXT_SIZE];
	/* SESSION_KEY */
	char			key[PATH_MAX];
	__u64			ttl;
	/* SESSION_DEVICE; the last three may be empty */
	char			client_id[SESSION_TEXT_SIZE];
	char			scope[SESSION_TEXT_SIZE];
	char			issuer_ca[PATH_MAX];
	char			refresh[ISSUER_TOKEN_SIZE] __sensitive;
	struct session_entry	service[SESSION_SERVICES];
};

/* "tree" and "upatch". */
const char *session_service_name(enum session_service service);

/* An empty session, or NULL; session_free() scrubs and frees it. */
struct session *session_new(void);
void session_free(struct session *session);

/*
 * The file of the session into path of PATH_MAX bytes: the one
 * SHIRUDO_BACKEND_SESSION names, or backend-session.json in the
 * shirudo directory of the user's configuration. -ENOENT, reported
 * under command, where the environment names no place for it.
 */
int session_path(const char *command, char *path);

/*
 * Read the session. -ENOENT, and nothing said, when there is none; any
 * other negative errno once reported under command: a file somebody
 * else owns or can read, or one login did not write.
 */
int session_read(const char *command, struct session *session);

/* Write the session in place of the one there. 0, or reported. */
int session_write(const char *command, const struct session *session);

/* Remove the session file, if there is one. 0, or reported. */
int session_remove(const char *command);

#endif /* SHIRUDO_BACKEND_SESSION_H */

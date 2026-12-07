/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Tokens from an OpenID Connect provider by the OAuth 2.0 device
 * authorization grant of RFC 8628: the user approves in a browser on
 * any device, and this host never sees a password.
 */

#ifndef SHIRUDO_BACKEND_OIDC_H
#define SHIRUDO_BACKEND_OIDC_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/compiler.h>
#include <shirudo/types.h>

#include "issuer.h"

#define OIDC_URL_SIZE	512u
#define OIDC_CODE_SIZE	1024u
/* The longest wait between two polls, and for the user, in seconds. */
#define OIDC_INTERVAL_MAX	60u
#define OIDC_EXPIRES_MAX	1800u

/* Where a provider takes the two requests of the grant. */
struct oidc_endpoints {
	char	device[OIDC_URL_SIZE];
	char	token[OIDC_URL_SIZE];
};

/* What a provider answers a device authorization request with. */
struct oidc_grant {
	char	device_code[OIDC_CODE_SIZE] __sensitive;
	char	user_code[64];
	char	verification_uri[OIDC_URL_SIZE];
	/* Empty where the provider gives none. */
	char	verification_uri_complete[OIDC_URL_SIZE];
	/* Seconds: 1 to OIDC_EXPIRES_MAX, and 1 to OIDC_INTERVAL_MAX. */
	__u64	expires_in;
	__u64	interval;
};

/* refresh is empty where the provider gives no refresh token. */
struct oidc_tokens {
	char	access[ISSUER_TOKEN_SIZE] __sensitive;
	char	refresh[ISSUER_TOKEN_SIZE] __sensitive;
};

/* Who to ask, and as which client. scope and ca_file may be NULL. */
struct oidc_provider {
	const char	*issuer;	/* https://<host>[:<port>][/<path>] */
	const char	*client_id;
	const char	*scope;
	const char	*ca_file;
};

/* Whether url is an https URL of bytes a terminal prints. */
bool oidc_url_is_https(const char *url);

/*
 * The endpoints of a provider's discovery document, which must name
 * issuer as its own and give both as https URLs. 0 or -EINVAL.
 */
int oidc_parse_discovery(const char *text, size_t len, const char *issuer,
			 struct oidc_endpoints *endpoints) __must_check;

/*
 * The answer to a device authorization request, whose code for the
 * user and addresses hold only bytes a terminal prints. 0 or -EINVAL.
 */
int oidc_parse_grant(const char *text, size_t len,
		     struct oidc_grant *grant) __must_check;

/*
 * The answer of the token endpoint with the HTTP status it came with:
 * 0 with the tokens, -EAGAIN while the user has not approved, -EBUSY
 * when the provider asks for slower polls, -EACCES when the user or
 * the provider said no, -ETIMEDOUT when the code or the refresh token
 * expired, and -EINVAL for anything else, an access token no service
 * would take for its size or that an Authorization header cannot carry
 * included.
 */
int oidc_parse_tokens(int status, const char *text, size_t len,
		      struct oidc_tokens *tokens) __must_check;

/*
 * Run the grant: ask for a code, tell the user under command where to
 * approve it, and poll until the provider answers. 0 with the tokens,
 * or a negative errno once reported.
 */
int oidc_login(const char *command, const struct oidc_provider *provider,
	       struct oidc_tokens *tokens) __must_check;

/*
 * Tokens for a refresh token. 0, with tokens->refresh the one to keep,
 * the old one where the provider gave no new one; -EACCES or
 * -ETIMEDOUT, unreported, when the provider takes it no longer; any
 * other negative errno once reported under command.
 */
int oidc_refresh(const char *command, const struct oidc_provider *provider,
		 const char *refresh, struct oidc_tokens *tokens) __must_check;

#endif /* SHIRUDO_BACKEND_OIDC_H */

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What an OpenID Connect provider answers the device authorization
 * grant of RFC 8628 with, read from JSON a host outside ours wrote.
 */

#include <errno.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "oidc.h"
#include "util/json.h"

/* RFC 8628, 3.2: the interval of a provider that gives none. */
#define INTERVAL_DEFAULT	5u

#define FIELD_STRING(name, array)					\
	{ .key = name, .type = JSON_T_STRING, .dst = array,		\
	  .dst_cap = sizeof(array) }

/* Whether text is bytes a terminal prints and a URL or a code may hold. */
static bool is_printable(const char *text)
{
	size_t i;

	for (i = 0; text[i]; i++) {
		if (text[i] <= ' ' || text[i] > '~')
			return false;
	}
	return true;
}

bool oidc_url_is_https(const char *url)
{
	return str_has_prefix(url, "https://") &&
	       url[sizeof("https://") - 1] && is_printable(url);
}

/* The b64token of RFC 6750, which a header carries as it is. */
static bool is_bearer(const char *token)
{
	size_t i;

	for (i = 0; token[i]; i++) {
		char c = token[i];

		if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
		    !(c >= '0' && c <= '9') && c != '-' && c != '.' &&
		    c != '_' && c != '~' && c != '+' && c != '/' && c != '=')
			return false;
	}
	return i > 0;
}

/*
 * json_parse() on the members of a reply, each a string or an integer,
 * with an empty string for each string the reply lacks.
 */
static int reply_parse(const char *text, size_t len, struct json_field *fields,
		       size_t n_fields)
{
	size_t i;
	int ret;

	ret = json_parse(text, len, fields, n_fields);
	if (ret)
		return ret;
	for (i = 0; i < n_fields; i++) {
		if (fields[i].type == JSON_T_STRING && !fields[i].seen)
			((char *)fields[i].dst)[0] = '\0';
	}
	return 0;
}

int oidc_parse_discovery(const char *text, size_t len, const char *issuer,
			 struct oidc_endpoints *endpoints)
{
	char named[OIDC_URL_SIZE] = "";
	struct json_field fields[] = {
		FIELD_STRING("issuer", named),
		FIELD_STRING("device_authorization_endpoint", endpoints->device),
		FIELD_STRING("token_endpoint", endpoints->token),
	};

	*endpoints = (struct oidc_endpoints){};
	if (reply_parse(text, len, fields, ARRAY_SIZE(fields)) ||
	    strcmp(named, issuer) || !oidc_url_is_https(endpoints->device) ||
	    !oidc_url_is_https(endpoints->token)) {
		*endpoints = (struct oidc_endpoints){};
		return -EINVAL;
	}
	return 0;
}

int oidc_parse_grant(const char *text, size_t len, struct oidc_grant *grant)
{
	__s64 expires_in = 0, interval = 0;
	struct json_field fields[] = {
		FIELD_STRING("device_code", grant->device_code),
		FIELD_STRING("user_code", grant->user_code),
		FIELD_STRING("verification_uri", grant->verification_uri),
		FIELD_STRING("verification_uri_complete",
			     grant->verification_uri_complete),
		{ .key = "expires_in", .type = JSON_T_INT, .dst = &expires_in },
		{ .key = "interval", .type = JSON_T_INT, .dst = &interval },
	};

	memzero_explicit(grant, sizeof(*grant));
	if (reply_parse(text, len, fields, ARRAY_SIZE(fields)) ||
	    !grant->device_code[0] || !grant->user_code[0] ||
	    !is_printable(grant->user_code) ||
	    !oidc_url_is_https(grant->verification_uri) ||
	    (grant->verification_uri_complete[0] &&
	     !oidc_url_is_https(grant->verification_uri_complete)) ||
	    !fields[4].seen || expires_in <= 0 ||
	    (fields[5].seen && interval < 0)) {
		memzero_explicit(grant, sizeof(*grant));
		return -EINVAL;
	}
	/* fields[4] is expires_in and fields[5] the interval. */
	if (!fields[5].seen)
		interval = INTERVAL_DEFAULT;
	grant->expires_in = min_t(__u64, expires_in, OIDC_EXPIRES_MAX);
	grant->interval = min_t(__u64, interval, OIDC_INTERVAL_MAX);
	if (!grant->interval)
		grant->interval = 1;
	return 0;
}

/* What the error member of a refusal by the token endpoint means. */
static int token_refusal(const char *error)
{
	if (!strcmp(error, "authorization_pending"))
		return -EAGAIN;
	if (!strcmp(error, "slow_down"))
		return -EBUSY;
	if (!strcmp(error, "access_denied"))
		return -EACCES;
	if (!strcmp(error, "expired_token") || !strcmp(error, "invalid_grant"))
		return -ETIMEDOUT;
	return -EINVAL;
}

int oidc_parse_tokens(int status, const char *text, size_t len,
		      struct oidc_tokens *tokens)
{
	char error[64] = "";
	struct json_field fields[] = {
		FIELD_STRING("access_token", tokens->access),
		FIELD_STRING("refresh_token", tokens->refresh),
		FIELD_STRING("error", error),
	};
	int ret;

	memzero_explicit(tokens, sizeof(*tokens));
	ret = reply_parse(text, len, fields, ARRAY_SIZE(fields));
	if (!ret && status == 200 && is_bearer(tokens->access))
		return 0;
	memzero_explicit(tokens, sizeof(*tokens));
	if (ret || status == 200)
		return -EINVAL;
	return token_refusal(error);
}

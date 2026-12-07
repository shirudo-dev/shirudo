// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The replies of an OpenID Connect provider as `shirudo backend login`
 * reads them. What the parsers take keeps its form: an endpoint and an
 * address for the user are https URLs a terminal prints, the code for
 * the user is too, the waits are within their bounds, and an access
 * token is one an Authorization header carries. A refusal leaves
 * nothing of the reply behind.
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include <shirudo/string.h>

#include "tools/shirudo-backend/oidc.h"

#define ISSUER	"https://id.example.com/realms/ops"

static bool all_zero(const void *object, size_t size)
{
	const __u8 *bytes = object;
	size_t i;

	for (i = 0; i < size; i++) {
		if (bytes[i])
			return false;
	}
	return true;
}

/* A terminated text of bytes from '!' to '~', at least min of them. */
static bool printable(const char *text, size_t size, size_t min)
{
	size_t i;

	for (i = 0; i < size && text[i]; i++) {
		if (text[i] < '!' || text[i] > '~')
			return false;
	}
	return i < size && i >= min;
}

static bool https(const char *url, size_t size)
{
	return printable(url, size, sizeof("https://")) &&
	       !memcmp(url, "https://", sizeof("https://") - 1);
}

static void check_discovery(const char *data, size_t size)
{
	struct oidc_endpoints endpoints;

	if (oidc_parse_discovery(data, size, ISSUER, &endpoints)) {
		if (!all_zero(&endpoints, sizeof(endpoints)))
			abort();
		return;
	}
	if (!https(endpoints.device, sizeof(endpoints.device)) ||
	    !https(endpoints.token, sizeof(endpoints.token)))
		abort();
}

static void check_grant(const char *data, size_t size)
{
	struct oidc_grant grant;

	if (oidc_parse_grant(data, size, &grant)) {
		if (!all_zero(&grant, sizeof(grant)))
			abort();
		return;
	}
	if (!grant.device_code[0] ||
	    !memchr(grant.device_code, '\0', sizeof(grant.device_code)) ||
	    !printable(grant.user_code, sizeof(grant.user_code), 1) ||
	    !https(grant.verification_uri, sizeof(grant.verification_uri)))
		abort();
	if (grant.verification_uri_complete[0] &&
	    !https(grant.verification_uri_complete,
		   sizeof(grant.verification_uri_complete)))
		abort();
	if (grant.expires_in < 1 || grant.expires_in > OIDC_EXPIRES_MAX ||
	    grant.interval < 1 || grant.interval > OIDC_INTERVAL_MAX)
		abort();
}

static void check_tokens(int status, const char *data, size_t size)
{
	struct oidc_tokens tokens;
	size_t i;
	int ret;

	ret = oidc_parse_tokens(status, data, size, &tokens);
	if (ret) {
		if (!all_zero(&tokens, sizeof(tokens)))
			abort();
		if (ret != -EINVAL && (status == 200 ||
				       (ret != -EAGAIN && ret != -EBUSY &&
					ret != -EACCES && ret != -ETIMEDOUT)))
			abort();
		return;
	}
	if (status != 200 ||
	    !memchr(tokens.refresh, '\0', sizeof(tokens.refresh)) ||
	    !printable(tokens.access, sizeof(tokens.access), 1))
		abort();
	for (i = 0; tokens.access[i]; i++) {
		char c = tokens.access[i];

		if (c == ' ' || c == '"' || c == '\\' || c == ',' || c == ';')
			abort();
	}
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	const char *text = (const char *)data;

	check_discovery(text, size);
	check_grant(text, size);
	check_tokens(200, text, size);
	check_tokens(400, text, size);
	return 0;
}

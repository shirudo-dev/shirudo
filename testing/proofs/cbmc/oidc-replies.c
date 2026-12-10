// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * oidc_parse_discovery(), oidc_parse_grant() and oidc_parse_tokens() of
 * tools/shirudo-backend/oidc_reply.c on a reply of an identity
 * provider, for every outcome json_parse() may give them. An endpoint
 * and an address for the user are taken only as https URLs of bytes a
 * terminal prints, the code for the user only of such bytes, the two
 * waits only within their bounds, and an access token only as one an
 * Authorization header carries, from a reply of status 200; a refusal
 * leaves nothing of the reply behind. json_parse() is held to its
 * contract by the json- proofs, so it is a model here. The room of a
 * token is 16 characters here, not the 4096 of issuer.h, which CBMC
 * cannot hold: the parser reads that room only through sizeof.
 */

#include "proof.h"

/* In place of tools/shirudo-backend/issuer.h. */
#define SHIRUDO_BACKEND_ISSUER_H
#define ISSUER_TOKEN_MAX	16u
#define ISSUER_TOKEN_SIZE	(ISSUER_TOKEN_MAX + 1u)

#include "../../../tools/shirudo-backend/oidc_reply.c"

/*
 * json_parse() as util/json.h promises it: one of its errors or 0, each
 * declared string written anywhere within its room and, where a parse
 * that succeeded has seen it, terminated there, and each integer any
 * value.
 */
int json_parse(const char *data, size_t len, struct json_field *fields,
	       size_t n_fields)
{
	size_t i, j;
	int ret;

	__CPROVER_assume(ret == 0 || ret == -EINVAL || ret == -E2BIG ||
			 ret == -ENOSPC);
	for (i = 0; i < n_fields; i++) {
		char *dst = fields[i].dst;
		bool seen;

		fields[i].seen = seen;
		if (fields[i].type == JSON_T_INT) {
			__s64 value;

			*(__s64 *)fields[i].dst = value;
			continue;
		}
		__CPROVER_assert(fields[i].type == JSON_T_STRING,
				 "strings and integers");
		for (j = 0; j < fields[i].dst_cap; j++) {
			char c;

			dst[j] = c;
		}
		if (seen && !ret)
			__CPROVER_assume(memchr(dst, '\0', fields[i].dst_cap));
	}
	return ret;
}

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

/* A terminated text of bytes from '!' to '~' within size, min at least. */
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

static void discovery(void)
{
	struct oidc_endpoints out;
	char issuer[4];
	size_t len;
	char doc;
	int ret;

	issuer[sizeof(issuer) - 1] = '\0';
	ret = oidc_parse_discovery(&doc, len, issuer, &out);
	__CPROVER_assert(ret == 0 || ret == -EINVAL, "taken or refused");
	if (ret) {
		__CPROVER_assert(all_zero(&out, sizeof(out)),
				 "a refusal leaves no part of the reply");
		return;
	}
	__CPROVER_assert(https(out.device, sizeof(out.device)) &&
			 https(out.token, sizeof(out.token)),
			 "both endpoints are https URLs a terminal prints");
}

static void grant(void)
{
	struct oidc_grant out;
	size_t len;
	char doc;
	int ret;

	ret = oidc_parse_grant(&doc, len, &out);
	__CPROVER_assert(ret == 0 || ret == -EINVAL, "taken or refused");
	if (ret) {
		__CPROVER_assert(all_zero(&out, sizeof(out)),
				 "a refusal leaves no part of the reply");
		return;
	}
	__CPROVER_assert(out.device_code[0], "there is a device code");
	__CPROVER_assert(printable(out.user_code, sizeof(out.user_code), 1),
			 "the user's code is bytes a terminal prints");
	__CPROVER_assert(https(out.verification_uri,
			       sizeof(out.verification_uri)),
			 "the address is an https URL a terminal prints");
	__CPROVER_assert(!out.verification_uri_complete[0] ||
			 https(out.verification_uri_complete,
			       sizeof(out.verification_uri_complete)),
			 "the address with the code is one too, or absent");
	__CPROVER_assert(out.expires_in >= 1 &&
			 out.expires_in <= OIDC_EXPIRES_MAX &&
			 out.interval >= 1 &&
			 out.interval <= OIDC_INTERVAL_MAX,
			 "the waits are within their bounds");
}

static bool bearer_byte(char c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
	       (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' ||
	       c == '~' || c == '+' || c == '/' || c == '=';
}

static void tokens(void)
{
	struct oidc_tokens out;
	size_t len, i;
	int status;
	char doc;
	int ret;

	ret = oidc_parse_tokens(status, &doc, len, &out);
	__CPROVER_assert(ret == 0 || ret == -EINVAL || ret == -EAGAIN ||
			 ret == -EBUSY || ret == -EACCES || ret == -ETIMEDOUT,
			 "taken, refused or one of the provider's four errors");
	if (ret) {
		__CPROVER_assert(all_zero(&out, sizeof(out)),
				 "a refusal leaves no part of the reply");
		__CPROVER_assert(ret == -EINVAL || status != 200,
				 "a provider's error comes with no status 200");
		return;
	}
	__CPROVER_assert(status == 200, "tokens come with status 200");
	for (i = 0; i < sizeof(out.access) && out.access[i]; i++)
		__CPROVER_assert(bearer_byte(out.access[i]),
				 "the access token is a b64token");
	__CPROVER_assert(i >= 1 && i <= ISSUER_TOKEN_MAX,
			 "the access token has 1 character to its room");
}

void harness(void)
{
	int which;

	if (which == 0)
		discovery();
	else if (which == 1)
		grant();
	else
		tokens();
}

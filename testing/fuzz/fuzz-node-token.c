// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The replies of an enrollment service to a node key, and the token file
 * and key file a target keeps. What the parsers take keeps its form: an
 * issued token and a session go into a header and a document as they
 * are, a node's name holds no control byte, and a file written again
 * reads back the same.
 */

#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include <shirudo/string.h>

#include "util/hex.h"
#include "util/node_key.h"
#include "util/node_token.h"

static const char token_chars[] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static bool is_token_text(const char *text, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		if (!memchr(token_chars, text[i], sizeof(token_chars) - 1))
			return false;
	return len > 0;
}

static void check_challenge(const char *data, size_t size)
{
	struct node_challenge challenge;
	size_t len;

	if (node_challenge_parse(data, size, &challenge))
		return;
	len = strlen(challenge.session);
	if (len > NODE_SESSION_MAX || !is_token_text(challenge.session, len))
		abort();
}

static void check_result(const char *data, size_t size)
{
	struct node_result result;
	size_t i;

	if (node_result_parse(data, size, &result))
		return;
	for (i = 0; result.node_id[i]; i++) {
		__u8 c = (__u8)result.node_id[i];

		if (c < 0x20 || c == 0x7f)
			abort();
	}
	if (!result.issued) {
		if (result.reason == NODE_REASON_NONE || result.token[0])
			abort();
		return;
	}
	if (result.reason != NODE_REASON_NONE || !result.node_id[0] ||
	    !node_token_valid(result.token, strlen(result.token)) ||
	    result.expires_in < NODE_TOKEN_LIFE_MIN ||
	    result.expires_in > NODE_TOKEN_LIFE_MAX)
		abort();
}

static void check_token_file(const char *data, size_t size)
{
	char text[NODE_TOKEN_FILE_MAX + 1];
	struct node_token token, again;
	size_t len;

	if (node_token_parse(data, size, &token))
		return;
	if (node_token_emit(&token, text, sizeof(text), &len) ||
	    node_token_parse(text, len, &again) ||
	    memneq_explicit(&token, &again, sizeof(token)))
		abort();
}

static void check_key_file(const char *data, size_t size)
{
	__u8 seed[NODE_KEY_SEED_LEN], again[NODE_KEY_SEED_LEN];
	char text[NODE_KEY_FILE_LEN + 1];

	if (node_key_parse(data, size, seed))
		return;
	hex_encode(seed, sizeof(seed), text);
	text[NODE_KEY_FILE_LEN - 1] = '\n';
	if (node_key_parse(text, NODE_KEY_FILE_LEN, again) ||
	    memneq_explicit(seed, again, sizeof(seed)))
		abort();
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	check_challenge((const char *)data, size);
	check_result((const char *)data, size);
	check_token_file((const char *)data, size);
	check_key_file((const char *)data, size);
	return 0;
}

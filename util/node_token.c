// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The messages that get a target a node token, and the file that keeps
 * the token until the target shuts down.
 */

#include <errno.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "crypto.h"
#include "hex.h"
#include "io.h"
#include "json.h"
#include "malloc.h"
#include "node_token.h"
#include "seal.h"

#define SCHEMA_ENROLL		"shirudo.node.enroll/1"
#define SCHEMA_RENEW		"shirudo.node.renew/1"
#define SCHEMA_CHALLENGE	"shirudo.node.challenge/1"
#define SCHEMA_ANSWER		"shirudo.node.answer/1"
#define SCHEMA_RESULT		"shirudo.node.result/1"
#define SCHEMA_MAX		32

/* Signed with their terminators, so that no tag is a prefix of another. */
#define TAG_ENROLL		"shirudo-node-enroll/1"
#define TAG_RENEW		"shirudo-node-renew/1"
#define TAG_MAX			32

static const char *const reason_names[] = {
	[NODE_REASON_NONE]	= "",
	[NODE_REASON_POLICY]	= "policy",
	[NODE_REASON_VERIFY]	= "verify",
	[NODE_REASON_EXPIRED]	= "expired",
	[NODE_REASON_UNKNOWN]	= "unknown",
	[NODE_REASON_BLOCKED]	= "blocked",
};

const char *node_reason_name(enum node_reason reason)
{
	return reason_names[reason];
}

bool node_token_valid(const char *token, size_t len)
{
	size_t i;

	if (!len || len > NODE_TOKEN_MAX)
		return false;
	for (i = 0; i < len; i++)
		if (!tenant_token_char(token[i]))
			return false;
	return true;
}

enum node_token_age node_token_age(const struct node_token *token, __u64 now)
{
	__u64 age;

	if (now < token->asked)
		return NODE_TOKEN_EXPIRED;
	age = now - token->asked;
	if (age >= token->life)
		return NODE_TOKEN_EXPIRED;
	return age >= token->life / 2 ? NODE_TOKEN_RENEW : NODE_TOKEN_FRESH;
}

/* The length of the document e wrote, terminated in its buffer. */
static int emit_finish(const struct json_emit *e, size_t *len)
{
	if (e->err)
		return e->err == -ENOSPC ? -E2BIG : e->err;
	if (e->len >= e->cap)
		return -E2BIG;
	e->buf[e->len] = '\0';
	*len = e->len;
	return 0;
}

int node_enroll_emit(const struct node_key *key, const char *tenant_token,
		     char *buf, size_t cap, size_t *len)
{
	struct json_emit e = { .buf = buf, .cap = cap };
	char public[BASE64_SIZE(NODE_KEY_PUBLIC_LEN)];
	int ret;

	if (!tenant_token_valid(tenant_token, strlen(tenant_token)))
		return -EINVAL;
	ret = base64_encode(key->public, sizeof(key->public), public,
			    sizeof(public));
	if (ret)
		return ret;
	json_obj_open(&e);
	json_kv_string(&e, "schema", SCHEMA_ENROLL);
	json_kv_string(&e, "public_key", public);
	json_kv_string(&e, "tenant_token", tenant_token);
	json_obj_close(&e);
	return emit_finish(&e, len);
}

int node_renew_emit(const __u8 key_id[NODE_KEY_ID_LEN], char *buf, size_t cap,
		    size_t *len)
{
	struct json_emit e = { .buf = buf, .cap = cap };
	char id[2 * NODE_KEY_ID_LEN + 1];

	hex_encode(key_id, NODE_KEY_ID_LEN, id);
	json_obj_open(&e);
	json_kv_string(&e, "schema", SCHEMA_RENEW);
	json_kv_string(&e, "node_key", id);
	json_obj_close(&e);
	return emit_finish(&e, len);
}

/* The tag with its NUL, the key's ID and the nonce. */
static int sign_nonce(const struct node_key *key, enum node_purpose purpose,
		      const __u8 nonce[NODE_NONCE_LEN],
		      __u8 signature[NODE_KEY_SIGNATURE_LEN])
{
	const char *tag = purpose == NODE_ENROLL ? TAG_ENROLL : TAG_RENEW;
	__u8 message[TAG_MAX + NODE_KEY_ID_LEN + NODE_NONCE_LEN];
	size_t len = strlen(tag) + 1;

	memcpy(message, tag, len);
	memcpy(message + len, key->id, NODE_KEY_ID_LEN);
	len += NODE_KEY_ID_LEN;
	memcpy(message + len, nonce, NODE_NONCE_LEN);
	len += NODE_NONCE_LEN;
	return node_key_sign(key, message, len, signature);
}

int node_answer_emit(const struct node_key *key, enum node_purpose purpose,
		     const struct node_challenge *challenge, char *buf,
		     size_t cap, size_t *len)
{
	struct json_emit e = { .buf = buf, .cap = cap };
	char text[BASE64_SIZE(NODE_KEY_SIGNATURE_LEN)];
	__u8 signature[NODE_KEY_SIGNATURE_LEN];
	int ret;

	ret = sign_nonce(key, purpose, challenge->nonce, signature);
	if (!ret)
		ret = base64_encode(signature, sizeof(signature), text,
				    sizeof(text));
	if (ret)
		return ret;
	json_obj_open(&e);
	json_kv_string(&e, "schema", SCHEMA_ANSWER);
	json_kv_string(&e, "session", challenge->session);
	json_kv_string(&e, "signature", text);
	json_obj_close(&e);
	return emit_finish(&e, len);
}

/* The session is copied into a document as it came, so its bytes are checked. */
static bool session_valid(const char *session)
{
	size_t i;

	for (i = 0; session[i]; i++) {
		char c = session[i];

		if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		      (c >= '0' && c <= '9') || c == '-' || c == '_'))
			return false;
	}
	return i >= 1 && i <= NODE_SESSION_MAX;
}

int node_challenge_parse(const char *doc, size_t len,
			 struct node_challenge *out)
{
	char schema[SCHEMA_MAX], nonce[2 * NODE_NONCE_LEN + 1];
	struct node_challenge parsed = {};
	struct json_field top[] = {
		{ "schema", JSON_T_STRING, schema, sizeof(schema), 0, NULL,
		  0 },
		{ "nonce", JSON_T_STRING, nonce, sizeof(nonce), 0, NULL, 0 },
		{ "session", JSON_T_STRING, parsed.session,
		  sizeof(parsed.session), 0, NULL, 0 },
	};

	*out = (struct node_challenge){};
	schema[0] = '\0';
	nonce[0] = '\0';
	if (len > NODE_CHALLENGE_MAX ||
	    json_parse(doc, len, top, ARRAY_SIZE(top)) ||
	    !top[0].seen || !top[1].seen || !top[2].seen ||
	    strcmp(schema, SCHEMA_CHALLENGE) ||
	    hex_decode(nonce, parsed.nonce, sizeof(parsed.nonce)) ||
	    !session_valid(parsed.session))
		return -EINVAL;
	*out = parsed;
	return 0;
}

/* 1 to max bytes without a control byte, so that it stays on its line. */
static bool line_valid(const char *line, size_t max)
{
	size_t i;

	for (i = 0; line[i]; i++) {
		__u8 c = (__u8)line[i];

		if (c < 0x20 || c == 0x7f)
			return false;
	}
	return i >= 1 && i <= max;
}

static enum node_reason reason_from_name(const char *name)
{
	size_t i;

	for (i = NODE_REASON_POLICY; i < ARRAY_SIZE(reason_names); i++) {
		if (!strcmp(name, reason_names[i]))
			return i;
	}
	return NODE_REASON_NONE;
}

static bool life_valid(__u64 life)
{
	return life >= NODE_TOKEN_LIFE_MIN && life <= NODE_TOKEN_LIFE_MAX;
}

static bool issued_whole(const struct node_result *result)
{
	return node_token_valid(result->token, strlen(result->token)) &&
	       life_valid(result->expires_in) &&
	       line_valid(result->node_id, NODE_ID_MAX);
}

static int result_parse(const char *doc, size_t len, struct node_result *out)
{
	char schema[SCHEMA_MAX], status[16], reason[16];
	__s64 expires_in = 0;
	struct json_field top[] = {
		{ "schema", JSON_T_STRING, schema, sizeof(schema), 0, NULL,
		  0 },
		{ "status", JSON_T_STRING, status, sizeof(status), 0, NULL,
		  0 },
		{ "token", JSON_T_STRING, out->token, sizeof(out->token), 0,
		  NULL, 0 },
		{ "expires_in", JSON_T_INT, &expires_in, 0, 0, NULL, 0 },
		{ "node_id", JSON_T_STRING, out->node_id,
		  sizeof(out->node_id), 0, NULL, 0 },
		{ "reason", JSON_T_STRING, reason, sizeof(reason), 0, NULL,
		  0 },
	};
	bool named;

	schema[0] = '\0';
	status[0] = '\0';
	reason[0] = '\0';
	if (len > NODE_RESULT_MAX ||
	    json_parse(doc, len, top, ARRAY_SIZE(top)) || !top[0].seen ||
	    !top[1].seen || strcmp(schema, SCHEMA_RESULT) || expires_in < 0)
		return -EINVAL;
	named = top[2].seen || top[3].seen || top[4].seen;
	if (!strcmp(status, "refused")) {
		out->reason = reason_from_name(reason);
		return named || out->reason == NODE_REASON_NONE ? -EINVAL : 0;
	}
	out->expires_in = (__u64)expires_in;
	out->issued = true;
	return strcmp(status, "issued") || top[5].seen || !issued_whole(out) ?
	       -EINVAL : 0;
}

int node_result_parse(const char *doc, size_t len, struct node_result *out)
{
	int ret;

	*out = (struct node_result){};
	ret = result_parse(doc, len, out);
	if (ret)
		memzero_explicit(out, sizeof(*out));
	return ret;
}

int node_token_emit(const struct node_token *token, char *out, size_t cap,
		    size_t *len)
{
	char id[2 * NODE_KEY_ID_LEN + 1];
	int n;

	if (!line_valid(token->url, ENROLL_URL_MAX - 1) ||
	    !life_valid(token->life) ||
	    !node_token_valid(token->token, strlen(token->token)))
		return -EINVAL;
	hex_encode(token->key_id, sizeof(token->key_id), id);
	n = strsprintf(out, cap, "%s\n%s\n%llu\n%llu\n%s\n", id, token->url,
		       token->asked, token->life, token->token);
	if (n < 0)
		return -E2BIG;
	*len = (size_t)n;
	return 0;
}

/* The line at *text, copied and terminated in out, and *text past it. */
static int next_line(const char **text, size_t *len, char *out, size_t cap)
{
	const char *end = memchr(*text, '\n', *len);
	size_t n;

	if (!end)
		return -EINVAL;
	n = (size_t)(end - *text);
	if (n >= cap || span_to_str(out, cap, *text, n))
		return -EINVAL;
	*text = end + 1;
	*len -= n + 1;
	return 0;
}

static int next_number(const char **text, size_t *len, __u64 *out)
{
	char line[21];

	if (next_line(text, len, line, sizeof(line)) ||
	    parse_u64(line, strlen(line), ~0ULL, out))
		return -EINVAL;
	return 0;
}

static int token_parse(const char *text, size_t len, struct node_token *out)
{
	char id[2 * NODE_KEY_ID_LEN + 1];

	if (len > NODE_TOKEN_FILE_MAX ||
	    next_line(&text, &len, id, sizeof(id)) ||
	    next_line(&text, &len, out->url, sizeof(out->url)) ||
	    next_number(&text, &len, &out->asked) ||
	    next_number(&text, &len, &out->life) ||
	    next_line(&text, &len, out->token, sizeof(out->token)) || len ||
	    hex_decode(id, out->key_id, sizeof(out->key_id)) ||
	    !line_valid(out->url, ENROLL_URL_MAX - 1) ||
	    !life_valid(out->life) ||
	    !node_token_valid(out->token, strlen(out->token)))
		return -EINVAL;
	return 0;
}

int node_token_parse(const char *text, size_t len, struct node_token *out)
{
	int ret;

	*out = (struct node_token){};
	ret = token_parse(text, len, out);
	if (ret)
		memzero_explicit(out, sizeof(*out));
	return ret;
}

int node_token_read(struct node_token *out)
{
	size_t len;
	char *text;
	int fd, ret;

	*out = (struct node_token){};
	fd = seal_open_sealed(NODE_TOKEN_PATH);
	if (fd < 0)
		return fd;
	ret = read_fd(fd, NODE_TOKEN_PATH, NODE_TOKEN_FILE_MAX, &text, &len);
	close(fd);
	if (ret)
		return ret;
	ret = node_token_parse(text, len, out);
	xfree(text, len + 1);
	return ret;
}

int node_token_write(const struct node_token *token)
{
	char text[NODE_TOKEN_FILE_MAX + 1] __sensitive;
	size_t len;
	int ret;

	ret = node_token_emit(token, text, sizeof(text), &len);
	if (!ret)
		ret = seal_write_file_mode(NODE_TOKEN_PATH, text, len, 0600);
	memzero_explicit(text, sizeof(text));
	return ret;
}

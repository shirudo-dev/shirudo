// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * enroll_challenge_parse() and enroll_result_parse() of util/enroll.c
 * on a reply of an enrollment service, for every outcome json_parse()
 * may give them. A challenge is taken only with a session token of 1 to
 * 1024 characters of [A-Za-z0-9_-], and a result only as enrolled, with
 * a key and a node named, or as refused with a reason; a node's name
 * holds no control byte; a refusal leaves nothing of the reply behind.
 * json_parse() is held to its contract by the json- proofs and
 * attest_challenge_parse() by attest-challenge, so both are models
 * here, as is the emitter that hands the one to the other.
 */

#include "proof.h"
#include "../../../util/hex.c"
#include "../../../util/enroll.c"

static bool parse_ok;

static void any_strings(struct json_field *fields, size_t n_fields, bool ok)
{
	size_t i, j;

	for (i = 0; i < n_fields; i++) {
		char *dst = fields[i].dst;
		bool seen;

		if (fields[i].type == JSON_T_OBJECT) {
			any_strings(fields[i].sub, fields[i].n_sub, ok);
			fields[i].seen = seen;
			continue;
		}
		__CPROVER_assert(fields[i].type == JSON_T_STRING,
				 "strings and objects of strings");
		for (j = 0; j < fields[i].dst_cap; j++) {
			char c;

			dst[j] = c;
		}
		if (seen && ok)
			__CPROVER_assume(memchr(dst, '\0', fields[i].dst_cap));
		fields[i].seen = seen;
	}
}

/*
 * json_parse() as util/json.h promises it: one of its errors or 0, and
 * each declared string written anywhere within its room and, where a
 * parse that succeeded has seen it, terminated there.
 */
int json_parse(const char *data, size_t len, struct json_field *fields,
	       size_t n_fields)
{
	int ret;

	__CPROVER_assume(ret == 0 || ret == -EINVAL || ret == -E2BIG ||
			 ret == -ENOSPC);
	parse_ok = !ret;
	any_strings(fields, n_fields, !ret);
	return ret;
}

int attest_challenge_parse(const char *doc, size_t len,
			   struct attest_challenge *out)
{
	bool taken;

	return taken ? 0 : -EINVAL;
}

void json_obj_open(struct json_emit *e)
{
}

void json_obj_open_key(struct json_emit *e, const char *key)
{
}

void json_obj_close(struct json_emit *e)
{
	int err;

	__CPROVER_assume(err == 0 || err == -ENOSPC || err == -EILSEQ);
	e->err = err;
}

void json_kv_string(struct json_emit *e, const char *key, const char *val)
{
	size_t len = strlen(val);

	__CPROVER_assert(len <= 2 * 256, "a member is written as a string");
}

static bool token_byte(char c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
	       (c >= '0' && c <= '9') || c == '-' || c == '_';
}

static void challenge(void)
{
	struct enroll_challenge out;
	size_t len, i;
	char doc;
	int ret;

	ret = enroll_challenge_parse(&doc, len, &out);
	__CPROVER_assert(ret == 0 || ret == -EINVAL, "taken or refused");
	if (ret) {
		__CPROVER_assert(out.session[0] == '\0' &&
				 out.challenge.blob_len == 0,
				 "a refusal leaves no part of the reply");
		return;
	}
	__CPROVER_assert(parse_ok && len <= ENROLL_CHALLENGE_MAX,
			 "taken only from a document within the limit");
	for (i = 0; i < sizeof(out.session) && out.session[i]; i++)
		__CPROVER_assert(token_byte(out.session[i]),
				 "the token holds only [A-Za-z0-9_-]");
	__CPROVER_assert(i >= 1 && i <= ENROLL_SESSION_MAX,
			 "the token has 1 to 1024 characters");
}

static void result(void)
{
	struct enroll_result out;
	size_t len, i;
	char doc;
	int ret;

	ret = enroll_result_parse(&doc, len, &out);
	__CPROVER_assert(ret == 0 || ret == -EINVAL, "taken or refused");
	if (ret) {
		__CPROVER_assert(!out.enrolled && out.node_id[0] == '\0' &&
				 out.reason == ENROLL_REASON_NONE,
				 "a refusal leaves no part of the reply");
		return;
	}
	__CPROVER_assert(parse_ok && len <= ENROLL_RESULT_MAX,
			 "taken only from a document within the limit");
	for (i = 0; i < sizeof(out.node_id) && out.node_id[i]; i++)
		__CPROVER_assert((__u8)out.node_id[i] >= 0x20 &&
				 out.node_id[i] != 0x7f,
				 "a node's name holds no control byte");
	__CPROVER_assert(i <= ENROLL_NODE_ID_MAX, "a node's name is terminated");
	if (out.enrolled)
		__CPROVER_assert(out.have_ak_name && out.node_id[0] &&
				 out.reason == ENROLL_REASON_NONE,
				 "enrolled names its key and node, and no reason");
	else
		__CPROVER_assert(out.reason >= ENROLL_REASON_POLICY &&
				 out.reason <= ENROLL_REASON_EXPIRED,
				 "refused gives one of the four reasons");
}

void harness(void)
{
	bool first;

	if (first)
		challenge();
	else
		result();
}

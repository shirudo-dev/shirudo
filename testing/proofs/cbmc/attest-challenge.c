// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * attest_challenge_parse() of util/attest.c on a challenge from a
 * network peer, for every outcome json_parse() may give it: it takes
 * only a shirudo-credential document that names an endorsement key
 * type, and what it hands to TPM2_ActivateCredential fits its buffers.
 * json_parse() itself is held to its contract by the json- proofs.
 */

#include "proof.h"
#include "../../../util/hex.c"
#include "../../../util/attest.c"

static struct {
	bool	called;
	int	ret;
	bool	all_seen;
	char	kind[32];
	char	type[16];
} parse;

static bool any_strings(struct json_field *fields, size_t n_fields, bool ok)
{
	bool all_seen = true;
	size_t i, j;

	for (i = 0; i < n_fields; i++) {
		char *dst = fields[i].dst;
		bool seen;

		if (fields[i].type == JSON_T_OBJECT) {
			if (!any_strings(fields[i].sub, fields[i].n_sub, ok))
				all_seen = false;
			fields[i].seen = true;
			continue;
		}
		__CPROVER_assert(fields[i].type == JSON_T_STRING,
				 "strings and one object of strings");
		for (j = 0; j < fields[i].dst_cap; j++) {
			char c;

			dst[j] = c;
		}
		if (seen && ok)
			__CPROVER_assume(memchr(dst, '\0', fields[i].dst_cap));
		fields[i].seen = seen;
		all_seen = all_seen && seen;
	}
	return all_seen;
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

	__CPROVER_assert(len <= ATTEST_CHALLENGE_MAX,
			 "no document past the limit is parsed");
	__CPROVER_assume(ret == 0 || ret == -EINVAL || ret == -E2BIG ||
			 ret == -ENOSPC);
	parse.called = true;
	parse.ret = ret;
	parse.all_seen = any_strings(fields, n_fields, !ret);
	memcpy(parse.kind, fields[0].dst, sizeof(parse.kind));
	memcpy(parse.type, fields[1].sub[0].dst, sizeof(parse.type));
	return ret;
}

void harness(void)
{
	struct attest_challenge out;
	size_t len;
	char doc;
	int ret;

	ret = attest_challenge_parse(&doc, len, &out);
	__CPROVER_assert(ret == 0 || ret == -EINVAL, "taken or refused");
	if (len > ATTEST_CHALLENGE_MAX)
		__CPROVER_assert(ret && !parse.called,
				 "a document past the limit is refused unread");
	if (ret)
		return;
	__CPROVER_assert(!parse.ret && parse.all_seen,
			 "taken only when every member parsed");
	__CPROVER_assert(!strcmp(parse.kind, "shirudo-credential"),
			 "taken only as a credential challenge");
	__CPROVER_assert(out.ek_rsa ? !strcmp(parse.type, "rsa") :
				      !strcmp(parse.type, ATTEST_EK_TYPE),
			 "the endorsement key type is the one named");
	__CPROVER_assert(out.ek_name_len == (out.ek_rsa ? TPM_NAME_LEN :
							  TPM_EK_NAME_LEN),
			 "the endorsement key's name is of its key's size");
	__CPROVER_assert(out.blob_len == (out.ek_rsa ?
					  TPM_ID_OBJECT_LEN :
					  TPM_ID_OBJECT_SHA384_LEN),
			 "the blob is whole, of its key's size");
	__CPROVER_assert(out.secret_len >= 1 &&
			 out.secret_len <= sizeof(out.secret),
			 "the seed fits and is not empty");
}

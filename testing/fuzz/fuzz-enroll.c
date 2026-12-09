// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The replies of an enrollment service and the DMI instance ID as a
 * target reads them. What the parsers take keeps its form: a session
 * token goes back in an answer, a result names its node without control
 * bytes, and an instance ID reads back as itself.
 */

#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include <shirudo/string.h>

#include "util/enroll.h"
#include "util/malloc.h"

static void check_challenge(const char *data, size_t size)
{
	static const char evidence[] = "{}";
	struct enroll_challenge challenge;
	size_t len, cap;
	char *answer;

	if (enroll_challenge_parse(data, size, &challenge))
		return;
	if (challenge.challenge.blob_len != (challenge.challenge.ek_rsa ?
					     TPM_ID_OBJECT_LEN :
					     TPM_ID_OBJECT_SHA384_LEN) ||
	    !challenge.challenge.secret_len ||
	    enroll_answer_emit(challenge.session, evidence,
			       sizeof(evidence) - 1, &answer, &len, &cap))
		abort();
	if (!span_find(answer, len, challenge.session))
		abort();
	xfree(answer, cap);
}

static void check_result(const char *data, size_t size)
{
	struct enroll_result result;
	size_t i;

	if (enroll_result_parse(data, size, &result))
		return;
	for (i = 0; result.node_id[i]; i++) {
		__u8 c = (__u8)result.node_id[i];

		if (c < 0x20 || c == 0x7f)
			abort();
	}
	if (result.enrolled ?
	    !result.have_ak_name || !result.node_id[0] ||
	    result.reason != ENROLL_REASON_NONE :
	    result.reason == ENROLL_REASON_NONE)
		abort();
}

static void check_instance_id(const char *data, size_t size)
{
	char id[ENROLL_INSTANCE_ID_SIZE], again[ENROLL_INSTANCE_ID_SIZE];

	if (enroll_instance_id(data, size, id))
		return;
	if (enroll_instance_id(id, strlen(id), again) || strcmp(id, again))
		abort();
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	check_challenge((const char *)data, size);
	check_result((const char *)data, size);
	check_instance_id((const char *)data, size);
	return 0;
}

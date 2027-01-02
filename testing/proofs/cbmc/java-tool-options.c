// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * java_tool_options() of util/java_agent.c, for an index digest of LEN
 * bytes of any value and a buffer of any size: the line is exactly
 * JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-javaagent:
 * /run/shirudo-java/java-agent.jar=<version>:shirudo.agent=<digest>"
 * and a newline, NUL-terminated within the buffer, or -E2BIG when it does
 * not fit, never a part of it.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/java_agent.c"

/* The version as JAR_AGENT_VERSION prints, a single digit. */
#define HEAD "JAVA_TOOL_OPTIONS=\"${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }" \
	     "-javaagent:/run/shirudo-java/java-agent.jar="
#define MID ":shirudo.agent="
#define TAIL "\"\n"

void harness(void)
{
	size_t head = sizeof(HEAD) - 1, mid = sizeof(MID) - 1;
	size_t tail = sizeof(TAIL) - 1;
	size_t len = head + 1 + mid + LEN + tail, cap, i;
	char *digest = any_bytes(LEN + 1), *out;
	int ret;

	_Static_assert(JAR_AGENT_VERSION < 10, "the version is one digit");
	for (i = 0; i < LEN; i++)
		__CPROVER_assume(digest[i]);
	digest[LEN] = '\0';
	__CPROVER_assume(cap <= len + 2);
	out = any_bytes(cap);

	ret = java_tool_options(digest, out, cap);
	if (len >= cap) {
		__CPROVER_assert(ret == -E2BIG, "a line that does not fit refused");
		__CPROVER_assert(!cap || !out[0], "and nothing of it left");
		return;
	}
	__CPROVER_assert(ret == (int)len && !out[len], "the whole line, terminated");
	__CPROVER_assert(!memcmp(out, HEAD, head), "the options it adds to");
	__CPROVER_assert(out[head] == '0' + JAR_AGENT_VERSION, "the agent version");
	__CPROVER_assert(!memcmp(out + head + 1, MID, mid), "the property");
	__CPROVER_assert(!memcmp(out + head + 1 + mid, digest, LEN), "the digest");
	__CPROVER_assert(!memcmp(out + len - tail, TAIL, tail), "the closing quote and newline");
}

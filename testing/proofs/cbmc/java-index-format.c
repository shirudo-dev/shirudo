// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * java_index_format() of util/java_agent.c, for 0 to 2 shields with
 * names of 0 to 2 bytes and any payloads, none held or each held at a
 * constant tick of one digit, into a buffer that is empty, ends inside
 * the last line, is one byte short or fits, each case one LEN: the index
 * is its header, the agent's line and one "shield <name> <64 hex>" line a
 * shield, with " <tick>" at the end of a held one, in order,
 * NUL-terminated within the buffer, or -E2BIG when it does not fit, never
 * fewer shields than it was given.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/hex.c"
#include "../../../util/java_agent.c"

/* LEN is the buffer's case, the count of shields, the name, then held. */
#define CASE (LEN % 4)
#define N (LEN / 4 % 3)
#define NAME (LEN / 12 % 3)
#define HELD (LEN / 36)
#define HASH UPATCH_PAYLOAD_HASH_LEN
#define HEAD "shirudo-java-index 1\nagent "
#define SHIELD "shield "
#define LINE (sizeof(SHIELD) - 1 + NAME + 1 + 2 * HASH + 2 * HELD + 1)

static const char hex_digits[] = "0123456789abcdef";

/* The 64 hex digits of p at out, as the index writes a payload. */
static bool hex_at(const char *out, const __u8 *p)
{
	size_t i;

	for (i = 0; i < HASH; i++)
		if (out[2 * i] != hex_digits[p[i] >> 4] ||
		    out[2 * i + 1] != hex_digits[p[i] & 0xf])
			return false;
	return true;
}

void harness(void)
{
	struct java_shield shields[N + 1];
	size_t len = sizeof(HEAD) - 1 + 2 * HASH + 1 + N * LINE;
	__u8 *agent = any_bytes(HASH);
	size_t cap, off, i, j;
	char *out;
	int ret;

	for (i = 0; i < N; i++) {
		char *name = any_bytes(NAME + 1);

		for (j = 0; j < NAME; j++)
			__CPROVER_assume(name[j] != '\0');
		name[NAME] = '\0';
		shields[i].name = name;
		/* Constant: a 64-bit division of any tick takes the solver minutes. */
		shields[i].held_at = HELD ? i + 7 : 0;
	}
	/* Empty, ends inside the last line, one byte short, fits. */
	cap = CASE == 0 ? 0 : CASE == 1 ? len - (N ? LINE / 2 : HASH) :
	      CASE == 2 ? len : len + 1;
	out = any_bytes(cap);

	ret = java_index_format(agent, shields, N, out, cap);
	if (cap <= len) {
		__CPROVER_assert(ret == -E2BIG, "an index that does not fit refused");
		return;
	}
	__CPROVER_assert(ret == (int)len && !out[len], "the whole index, terminated");
	__CPROVER_assert(!memcmp(out, HEAD, sizeof(HEAD) - 1), "the header");
	off = sizeof(HEAD) - 1;
	__CPROVER_assert(hex_at(out + off, agent) && out[off + 2 * HASH] == '\n',
			 "the agent's payload");
	off += 2 * HASH + 1;
	for (i = 0; i < N; i++) {
		__CPROVER_assert(!memcmp(out + off, SHIELD, sizeof(SHIELD) - 1),
				 "a shield line");
		off += sizeof(SHIELD) - 1;
		__CPROVER_assert(!memcmp(out + off, shields[i].name, NAME) &&
				 out[off + NAME] == ' ',
				 "the shield's name");
		off += NAME + 1;
		__CPROVER_assert(hex_at(out + off, shields[i].payload),
				 "the shield's payload");
		off += 2 * HASH;
		if (HELD) {
			__CPROVER_assert(out[off] == ' ' &&
					 out[off + 1] == '0' + (char)shields[i].held_at,
					 "the tick of its load");
			off += 2;
		}
		__CPROVER_assert(out[off] == '\n', "the end of the line");
		off++;
	}
}

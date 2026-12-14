// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * utf8_cut() of util/string.c on every text of LEN bytes and every
 * limit: it keeps the whole text or as much of it as the limit takes,
 * and splits no well-formed UTF-8 character.
 */

#include "proof.h"
#include "../../../util/string.c"

void harness(void)
{
	char *s = any_bytes(LEN);
	size_t max, kept, back;

	kept = utf8_cut(s, LEN, max);
	if (max >= LEN) {
		__CPROVER_assert(kept == LEN, "the whole of a text the limit takes");
		return;
	}
	__CPROVER_assert(kept <= max, "no more than the limit");
	__CPROVER_assert(kept == max ||
			 kept + utf8_width(s + kept, LEN - kept) > max,
			 "less than the limit only before a character that crosses it");
	for (back = 1; back < 4 && back <= kept; back++)
		__CPROVER_assert(utf8_width(s + kept - back, LEN - kept + back) <= back,
				 "no character that starts before the cut ends after it");
}

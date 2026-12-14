// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * set_detail() of util/conditions.c, which formats the details that list
 * names, on every text of up to LEN bytes, the long ones behind a filler:
 * the whole text where the detail holds it, its start and "..." where
 * not, cut where no well-formed UTF-8 character is split, and "?" once
 * the text outgrows the buffer it is formatted in.
 */

/* util/string.c is included behind a file that includes its header. */
#define STRING_INTERNAL

#include "proof.h"
#include "../../../util/conditions.c"
#include "../../../util/string.c"

/* The buffer set_detail() formats in. */
#define TEXT_MAX	1024

/*
 * A thousand bytes of any contents cost CBMC minutes. A text that long
 * starts with 832 bytes the format itself holds, which is as good a start
 * to cut as any, and ends in up to 192 of any contents.
 */
#define X16		"xxxxxxxxxxxxxxxx"
#define X64		X16 X16 X16 X16
#define X256		X64 X64 X64 X64
#if LEN > 832
#define FILLER		X256 X256 X256 X64
#else
#define FILLER		""
#endif
#define FILLED		(sizeof(FILLER) - 1)

/* The longest character is four bytes, so a cut gives up three at most. */
#define CUT_SLACK	3

/*
 * A text that the detail does not hold: its start and three dots. The
 * start ends at the room left for it, or before a character that would
 * cross that end, and after every character that starts before it.
 */
static void cut_text(const struct condition *c, const char *text, size_t len)
{
	size_t room = sizeof(c->detail) - 4;
	size_t kept, back, i;

	for (kept = room - CUT_SLACK; kept < room; kept++) {
		if (!strcmp(c->detail + kept, "..."))
			break;
	}
	__CPROVER_assert(!strcmp(c->detail + kept, "..."),
			 "three dots after a start that gives up three bytes at most");
	__CPROVER_assert(!memcmp(c->detail, text, room - CUT_SLACK),
			 "the start of a longer text");
	for (i = room - CUT_SLACK; i < kept; i++)
		__CPROVER_assert(c->detail[i] == text[i],
				 "the start of a longer text, up to the cut");
	__CPROVER_assert(kept == room ||
			 kept + utf8_width(text + kept, len - kept) > room,
			 "a shorter start only before a character that crosses the room");
	for (back = 1; back <= CUT_SLACK; back++)
		__CPROVER_assert(utf8_width(text + kept - back, len - kept + back) <= back,
				 "no character that starts before the cut ends after it");
}

void harness(void)
{
	char *names = any_bytes(LEN - FILLED + 1);
	struct condition c;
	size_t len;

	names[LEN - FILLED] = '\0';
	len = FILLED + strlen(names);
	set_detail(&c, "ALERT", FILLER "%s", names);
	__CPROVER_assert(!strcmp(c.status, "ALERT"), "the status given");
	if (len < sizeof(c.detail))
		__CPROVER_assert(!strcmp(c.detail, names),
				 "the whole text where the detail holds it");
	else if (len < TEXT_MAX)
		cut_text(&c, FILLED ? FILLER : names, len);
	else
		__CPROVER_assert(!strcmp(c.detail, "?"),
				 "no text that outgrows the formatter");
}

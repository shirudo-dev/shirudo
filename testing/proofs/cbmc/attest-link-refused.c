// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * attest_parse_link_refused() of util/attest.c, which reads what follows
 * the kind of attest predict's --event=link-refused, on strings of LEN
 * bytes whose digest is fixed in its middle: accepted exactly when the
 * five fields of a link on a device or the six of a link into a file
 * are there within their bounds, into their values.
 */

#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/hex.c"
#include "../../../util/attest.c"

static int digit(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/*
 * Any 3 bytes, 62 digits and any bytes after them: a name of one byte
 * has the first and the last digit of its digest among those. A string
 * of more than FREE bytes, there to reach the limit of a device index,
 * is any 3 bytes, 62 digits, any byte, ":p:42949672", any bytes and
 * ":c", and one of more than INDEX bytes the same with ":p:0f:42949672"
 * for the limit of an offset. One of more than SYMBOLIC bytes, there to
 * reach the limits of a program and of a category, is any 3 bytes, 62
 * digits, any 3 bytes, 61 letters, any 6 bytes, 28 letters and any
 * byte. No length here reaches the limit of a build ID, which the
 * attest unit suite holds the parser to.
 */
#define DIGITS_AT	3
#define DIGITS_END	65
#define FREE		77
#define INDEX		82
#define SYMBOLIC	100
#define LONG		(DIGITS_END + 1 + 2 + 61 + 6 + 28 + 1)

static void fixed(char *s, size_t at, const char *text)
{
	size_t i;

	for (i = 0; text[i]; i++)
		s[at + i] = text[i];
}

static char *any_spec(void)
{
	char *s = any_bytes(LEN + 1);
	size_t i;

	for (i = DIGITS_AT; i < DIGITS_END; i++)
		s[i] = 'a';
	if (LEN > SYMBOLIC) {
		__CPROVER_assert(LEN == LONG, "the one long string");
		for (i = 0; i < 61; i++)
			s[DIGITS_END + 3 + i] = 'x';
		for (i = 0; i < 28; i++)
			s[LEN - 29 + i] = 'x';
	} else if (LEN > INDEX) {
		fixed(s, DIGITS_END + 1, ":p:0f:42949672");
		fixed(s, LEN - 2, ":c");
	} else if (LEN > FREE) {
		fixed(s, DIGITS_END + 1, ":p:42949672");
		fixed(s, LEN - 2, ":c");
	}
	return s;
}

/* The first c among the bytes of s from the one at from on, or LEN. */
static size_t first(const char *s, size_t from, char c)
{
	size_t at = LEN, i;

	for (i = LEN; i > 0; i--)
		if (i - 1 >= from && s[i - 1] == c)
			at = i - 1;
	return at;
}

/*
 * CBMC 5.95 takes a read at an index the data gives, from a struct that
 * starts with an array of char, from that first member: the link is held
 * behind another type, and read at the indices the loops give.
 */
struct held_link {
	__u64				first;
	struct attest_link_refused	link;
};

/* The decimal digits of s from start up to end, as parse_u64() reads them. */
static bool decimal(const char *s, size_t start, size_t end, __u64 *value)
{
	bool digits = end < LEN && end > start;
	size_t i;

	*value = 0;
	for (i = 0; i < LEN; i++) {
		if (i < start || i >= end)
			continue;
		if (s[i] < '0' || s[i] > '9')
			digits = false;
		else if (*value <= UINT32_MAX)
			*value = *value * 10 + (__u64)(s[i] - '0');
	}
	return digits && *value <= UINT32_MAX;
}

void harness(void)
{
	size_t eq, colon, program_end, second_end, third_end, category_at;
	size_t program_len, build_id_len, category_len, i;
	bool hex = true, in_file, index_ok, offset_ok, ok;
	struct held_link held;
	__u64 index, offset;
	char *s;
	int ret;

	s = any_spec();
	__CPROVER_assume(!s[LEN] && strnlen(s, LEN) == LEN);
	ret = attest_parse_link_refused(s, &held.link);

	eq = first(s, 0, '=');
	colon = first(s, eq, ':');
	program_end = first(s, colon + 1, ':');
	second_end = first(s, program_end + 1, ':');
	third_end = first(s, second_end + 1, ':');
	for (i = 0; i < LEN; i++) {
		if (i > eq && i < colon && digit(s[i]) < 0)
			hex = false;
	}
	/* A fourth field makes it a link into a file. */
	in_file = third_end < LEN;
	index_ok = decimal(s, program_end + 1, second_end, &index) && index >= 1;
	offset_ok = decimal(s, second_end + 1, third_end, &offset);
	category_at = (in_file ? third_end : second_end) + 1;
	program_len = program_end < LEN ? program_end - colon - 1 : 0;
	build_id_len = in_file ? second_end - program_end - 1 : 0;
	category_len = second_end < LEN ? LEN - category_at : 0;
	ok = eq >= 1 && eq <= UPATCH_NAME_MAX && colon < LEN &&
	     colon - eq - 1 == 64 && hex &&
	     program_len >= 1 && program_len <= CHAIN_LINK_PROGRAM_MAX &&
	     second_end < LEN &&
	     category_len >= 1 && category_len <= CHAIN_LINK_CATEGORY_MAX;
	if (in_file)
		ok = ok && build_id_len >= 1 &&
		     build_id_len <= CHAIN_LINK_BUILD_ID_MAX && offset_ok &&
		     first(s, category_at, ':') == LEN;
	else
		ok = ok && index_ok;
	__CPROVER_assert(!ret == ok,
			 "a name, a digest, a program, an index or a build ID and an offset, and a category");
	if (ret)
		return;

	__CPROVER_assert(strnlen(held.link.name, sizeof(held.link.name)) == eq,
			 "the name's length");
	__CPROVER_assert(strnlen(held.link.program,
				 sizeof(held.link.program)) == program_len,
			 "the program's length");
	__CPROVER_assert(strnlen(held.link.build_id,
				 sizeof(held.link.build_id)) == build_id_len,
			 "the build ID's length, none for a device");
	__CPROVER_assert(strnlen(held.link.category,
				 sizeof(held.link.category)) == category_len,
			 "the category's length");
	for (i = 0; i < LEN; i++) {
		if (i < eq)
			__CPROVER_assert(held.link.name[i] == s[i], "the name");
		if (i < program_len)
			__CPROVER_assert(held.link.program[i] == s[colon + 1 + i],
					 "the program");
		if (i < build_id_len)
			__CPROVER_assert(held.link.build_id[i] ==
					 s[program_end + 1 + i], "the build ID");
		if (i < category_len)
			__CPROVER_assert(held.link.category[i] ==
					 s[category_at + i], "the category");
	}
	for (i = 0; i < 32; i++)
		__CPROVER_assert(held.link.payload[i] ==
				 digit(s[eq + 1 + 2 * i]) * 16 +
				 digit(s[eq + 2 + 2 * i]),
				 "the value of the digest's digits");
	__CPROVER_assert(held.link.ifindex == (in_file ? 0 : index),
			 "the device index, none for a file");
	__CPROVER_assert(held.link.offset == (in_file ? offset : 0),
			 "the offset, none for a device");
}

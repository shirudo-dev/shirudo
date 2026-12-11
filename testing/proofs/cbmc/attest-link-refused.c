// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * attest_parse_link_refused() of util/attest.c, which reads what follows
 * the kind of attest predict's --event=link-refused, on strings of LEN
 * bytes whose digest is fixed in its middle: accepted exactly when the
 * five fields are there within their bounds, into their values.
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
 * ":c". One of more than SYMBOLIC bytes, there to reach the limits of a
 * program and of a category, is any 3 bytes, 62 digits, any 3 bytes, 61
 * letters, any 6 bytes, 28 letters and any byte.
 */
#define DIGITS_AT	3
#define DIGITS_END	65
#define FREE		75
#define SYMBOLIC	100
#define LONG		(DIGITS_END + 1 + 2 + 61 + 6 + 28 + 1)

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
	} else if (LEN > FREE) {
		static const char index[] = ":p:42949672";

		for (i = 0; i < sizeof(index) - 1; i++)
			s[DIGITS_END + 1 + i] = index[i];
		s[LEN - 2] = ':';
		s[LEN - 1] = 'c';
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

void harness(void)
{
	size_t eq, colon, program_end, index_end, program_len, category_len, i;
	bool hex = true, decimal = true, ok;
	struct held_link held;
	__u64 ifindex = 0;
	char *s;
	int ret;

	s = any_spec();
	__CPROVER_assume(!s[LEN] && strnlen(s, LEN) == LEN);
	ret = attest_parse_link_refused(s, &held.link);

	eq = first(s, 0, '=');
	colon = first(s, eq, ':');
	program_end = first(s, colon + 1, ':');
	index_end = first(s, program_end + 1, ':');
	for (i = 0; i < LEN; i++) {
		if (i > eq && i < colon && digit(s[i]) < 0)
			hex = false;
		if (i <= program_end || i >= index_end)
			continue;
		if (s[i] < '0' || s[i] > '9')
			decimal = false;
		else if (ifindex <= UINT32_MAX)
			ifindex = ifindex * 10 + (__u64)(s[i] - '0');
	}
	program_len = program_end < LEN ? program_end - colon - 1 : 0;
	category_len = index_end < LEN ? LEN - index_end - 1 : 0;
	ok = eq >= 1 && eq <= UPATCH_NAME_MAX && colon < LEN &&
	     colon - eq - 1 == 64 && hex &&
	     program_len >= 1 && program_len <= CHAIN_LINK_PROGRAM_MAX &&
	     index_end < LEN && index_end > program_end + 1 && decimal &&
	     ifindex >= 1 && ifindex <= UINT32_MAX &&
	     category_len >= 1 && category_len <= CHAIN_LINK_CATEGORY_MAX;
	__CPROVER_assert(!ret == ok,
			 "a name, a digest, a program, an index and a category");
	if (ret)
		return;

	__CPROVER_assert(strnlen(held.link.name, sizeof(held.link.name)) == eq,
			 "the name's length");
	__CPROVER_assert(strnlen(held.link.program,
				 sizeof(held.link.program)) == program_len,
			 "the program's length");
	__CPROVER_assert(strnlen(held.link.category,
				 sizeof(held.link.category)) == category_len,
			 "the category's length");
	for (i = 0; i < LEN; i++) {
		if (i < eq)
			__CPROVER_assert(held.link.name[i] == s[i], "the name");
		if (i < program_len)
			__CPROVER_assert(held.link.program[i] == s[colon + 1 + i],
					 "the program");
		if (i < category_len)
			__CPROVER_assert(held.link.category[i] ==
					 s[index_end + 1 + i], "the category");
	}
	for (i = 0; i < 32; i++)
		__CPROVER_assert(held.link.payload[i] ==
				 digit(s[eq + 1 + 2 * i]) * 16 +
				 digit(s[eq + 2 + 2 * i]),
				 "the value of the digest's digits");
	__CPROVER_assert(held.link.ifindex == ifindex, "the device index");
}

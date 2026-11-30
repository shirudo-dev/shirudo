// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * enroll_instance_id() of util/enroll.c on every DMI board asset tag of
 * LEN bytes: it takes exactly "i-" and 8 to 17 lowercase hex digits,
 * with or without one newline behind, and what it takes is that text,
 * terminated.
 */

#include "proof.h"
#include "../../../util/enroll.c"

static bool shaped(const char *text, size_t len)
{
	size_t i;

	if (len && text[len - 1] == '\n')
		len--;
	if (len < 10 || len > 19 || text[0] != 'i' || text[1] != '-')
		return false;
	for (i = 2; i < len; i++) {
		if (!((text[i] >= '0' && text[i] <= '9') ||
		      (text[i] >= 'a' && text[i] <= 'f')))
			return false;
	}
	return true;
}

void harness(void)
{
	char id[ENROLL_INSTANCE_ID_SIZE];
	char *text = any_bytes(LEN + 1);
	size_t id_len, i;
	int ret;

	ret = enroll_instance_id(text, LEN, id);
	__CPROVER_assert(ret == 0 || ret == -EINVAL, "taken or refused");
	__CPROVER_assert((ret == 0) == shaped(text, LEN),
			 "taken exactly when i- and 8 to 17 hex digits");
	if (ret)
		return;
	id_len = LEN - (text[LEN - 1] == '\n');
	__CPROVER_assert(id[id_len] == '\0', "terminated at its length");
	for (i = 0; i < id_len; i++)
		__CPROVER_assert(id[i] == text[i], "the text itself");
}

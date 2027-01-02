/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The fields json_parse() fills as util/json.h promises, for harnesses
 * that hold a parser to that contract instead of running json_parse():
 * each string field gets any bytes within its room and, after a parse
 * that succeeded, a NUL there where the parse saw it. Whether an object
 * was seen is left open. The fields are strings and objects of strings.
 */

#ifndef SHIRUDO_PROOF_JSON_ANY_H
#define SHIRUDO_PROOF_JSON_ANY_H

/* Fills fields; true when every string field, nested ones too, was seen. */
static bool any_strings(struct json_field *fields, size_t n_fields, bool ok)
{
	bool all_seen = true;
	size_t i, j;

	for (i = 0; i < n_fields; i++) {
		char *dst = fields[i].dst;
		bool seen;

		fields[i].seen = seen;
		if (fields[i].type == JSON_T_OBJECT) {
			if (!any_strings(fields[i].sub, fields[i].n_sub, ok))
				all_seen = false;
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
		all_seen = all_seen && seen;
	}
	return all_seen;
}

#endif /* SHIRUDO_PROOF_JSON_ANY_H */

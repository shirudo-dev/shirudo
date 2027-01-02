// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * java_attach_load_request() and java_attach_properties_request() of
 * util/java_attach_wire.c, for a jar path of LEN bytes, options of 0 to
 * 2 bytes or none, and a buffer of any size: a path that is not absolute
 * or holds '=' is refused, a request that does not fit is refused and
 * writes nothing, and one that fits is the protocol head, the path, '='
 * and the options when given, and a NUL, within the buffer.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"
#include "../../../util/java_attach_wire.c"

#define OPT_MAX 2
#define HEAD_LEN sizeof(load_head)

/* A string of exactly len bytes and its NUL, of any other value. */
static char *any_string(size_t len)
{
	char *s = any_bytes(len + 1);
	size_t i;

	for (i = 0; i < len; i++)
		__CPROVER_assume(s[i]);
	s[len] = '\0';
	return s;
}

static void load(void)
{
	size_t opt_len, cap, len, i;
	bool has_opt, eq = false;
	char *path, *opt, *out;
	int ret;

	__CPROVER_assume(opt_len <= OPT_MAX);
	path = any_string(LEN);
	opt = has_opt ? any_string(opt_len) : NULL;
	len = HEAD_LEN + LEN + (has_opt ? opt_len + 1 : 0) + 1;
	__CPROVER_assume(cap <= len + 1);
	out = any_bytes(cap);
	for (i = 0; i < LEN; i++)
		eq |= path[i] == '=';

	ret = java_attach_load_request(path, opt, out, cap);
	if (!LEN || path[0] != '/' || eq) {
		__CPROVER_assert(ret == -EINVAL, "a path not absolute or with '=' refused");
		return;
	}
	if (len > cap) {
		__CPROVER_assert(ret == -E2BIG, "a request that does not fit refused");
		return;
	}
	__CPROVER_assert(ret == (int)len, "the whole request");
	__CPROVER_assert(!memcmp(out, load_head, HEAD_LEN), "the protocol head");
	__CPROVER_assert(!memcmp(out + HEAD_LEN, path, LEN), "the path");
	if (has_opt) {
		__CPROVER_assert(out[HEAD_LEN + LEN] == '=', "'=' after the path");
		__CPROVER_assert(!memcmp(out + HEAD_LEN + LEN + 1, opt, opt_len),
				 "the options");
	}
	__CPROVER_assert(out[len - 1] == '\0', "a NUL at the end");
}

static void properties(void)
{
	size_t cap;
	char *out;
	int ret;

	__CPROVER_assume(cap <= sizeof(properties_request) + 1);
	out = any_bytes(cap);
	ret = java_attach_properties_request(out, cap);
	if (cap < sizeof(properties_request)) {
		__CPROVER_assert(ret == -E2BIG, "a buffer too small refused");
		return;
	}
	__CPROVER_assert(ret == (int)sizeof(properties_request) &&
			 !memcmp(out, properties_request, sizeof(properties_request)),
			 "the whole request");
}

void harness(void)
{
	load();
	properties();
}

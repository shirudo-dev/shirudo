// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * policy_path_valid() of util/upatch.c on any bytes and any size it is
 * told of up to SIZE: a path it accepts is absolute, ends within that
 * size and within 255 bytes, does not end in '/' and has no wildcard
 * before its last component.
 */

#include "proof.h"
#include "../../../util/upatch.c"

#define SIZE	(UPATCH_POLICY_PATH_LEN_MAX + 3)

void harness(void)
{
	size_t size, len, last_slash = 0, any;
	const char *path;

	path = any_bytes(SIZE);
	__CPROVER_assume(size <= SIZE);
	if (!policy_path_valid(path, size))
		return;
	for (len = 0; len < SIZE && path[len]; len++)
		if (path[len] == '/')
			last_slash = len;
	__CPROVER_assert(path[0] == '/' && len < size &&
			 len <= UPATCH_POLICY_PATH_LEN_MAX,
			 "an absolute path of at most 255 bytes that ends within its size");
	__CPROVER_assert(last_slash + 1 < len, "a last component");
	__CPROVER_assume(any < last_slash);
	__CPROVER_assert(path[any] != '*' && path[any] != '?',
			 "no wildcard in a directory");
}

/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_UNIT_TREE_TEST_H
#define SHIRUDO_UNIT_TREE_TEST_H

#include <shirudo/string.h>

#include "bpm_tree.h"
#include "malloc.h"
#include "unit.h"

static inline void tree_test_value(char (**rows)[TREE_STRING_MAX], int *n,
				   const char *value)
{
	char (*grown)[TREE_STRING_MAX];

	ASSERT_TRUE(*n >= 0 && *n < TREE_MAX_SELECTOR_VALUES);
	grown = xreallocarray(*rows, (size_t)*n, (size_t)*n + 1,
			      sizeof(*grown));
	ASSERT_FALSE(!grown);
	*rows = grown;
	ASSERT_TRUE(strscpy(grown[(*n)++], value, sizeof(*grown)) >= 0);
}

#endif

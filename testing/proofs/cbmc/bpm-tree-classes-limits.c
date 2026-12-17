// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The class table's production limits. Naming a fifth and a ninth
 * value grows the field without losing its choices. At the field
 * limit a known key is still found and a new one is refused. A
 * product of 4095 leaves room for the class uname() fails on, and
 * a product of 4096 does not.
 */

#define MALLOC_INTERNAL
#define STRING_INTERNAL

#include "proof.h"
#include "../../../tools/shirudo-build/tree-classes.c"
#include "../../../util/malloc.c"
#include "../../../util/string.c"

static const char *const keys[] = {
	"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m",
};

static void field_grows(void)
{
	struct tree_work work = { .left = (1ULL << 32) };
	struct tree_class_field f = {};
	__u64 product = 1;
	int ret = 0;

	for (int i = 0; !ret && i < 9; i++)
		ret = class_name(&f, keys[i], &product, &work);
	__CPROVER_assert(!ret && f.cap == 16 && f.n_values == 9 &&
			 product == 10 && !work.out, "the field grows twice");
	for (int i = 0; !ret && i < 9; i++)
		__CPROVER_assert(class_choice(&f, keys[i], &work) == i + 1,
				 "the old choices keep their indexes");
	xfree(f.values, (size_t)f.cap * sizeof(*f.values));
}

static void fields_are_bounded(void)
{
	struct tree_classes tc = { .n_fields = FIELD_KEYS };
	struct tree_work work = { .left = (1ULL << 32) };

	for (int i = 0; i < TREE_CLASS_FIELDS - FIELD_KEYS; i++)
		__CPROVER_assert(class_key(&tc, keys[i], true, &work) ==
				 &tc.fields[FIELD_KEYS + i], "a field each");
	__CPROVER_assert(tc.n_fields == TREE_CLASS_FIELDS &&
			 class_key(&tc, keys[0], true, &work) == &tc.fields[FIELD_KEYS],
			 "a known key can be reused at capacity");
	__CPROVER_assert(!class_key(&tc, keys[0], false, &work) &&
			 tc.n_fields == TREE_CLASS_FIELDS && !work.out,
			 "another field is refused at capacity");
}

static void classes_are_bounded(void)
{
	const char *values[16];
	struct tree_class_field f = { .values = values, .cap = 16, .n_values = 11 };
	struct tree_class_field absent = {};
	struct tree_work work = { .left = (1ULL << 32) };
	__u64 product = 12 * 315, full = 2048;

	for (int i = 0; i < f.n_values; i++)
		values[i] = keys[i];
	__CPROVER_assert(!class_name(&f, keys[11], &product, &work) &&
			 product + 1 == TREE_CLASSES_MAX && f.n_values == 12,
			 "the last product that fits with the blind class");
	__CPROVER_assert(class_name(&absent, keys[0], &full, &work) == -E2BIG &&
			 full == 2048 && !absent.n_values && !work.out,
			 "a product of 4096 plus the blind class is refused");
}

void harness(void)
{
	field_grows();
	fields_are_bounded();
	classes_are_bounded();
}

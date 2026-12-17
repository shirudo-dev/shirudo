// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>

#include <shirudo/string.h>

#include "bpm_tree.h"
#include "tools/shirudo-build/tree-classes.h"
#include "tree-test.h"
#include "unit.h"

#define MANY ((struct tree_work){ .left = 1ULL << 32 })

static void set(char *dst, size_t cap, const char *src)
{
	ASSERT_TRUE(strscpy(dst, src, cap) >= 0);
}

static void pair(struct tree_selector_kv **kvs, int *n, const char *key,
		 const char *value)
{
	struct tree_selector_kv *kv;

	ASSERT_EQ(tree_selector_kv_add(kvs, n, TREE_MAX_LABELS, &kv), 0);
	set(kv->key, sizeof(kv->key), key);
	tree_test_value(&kv->values, &kv->n_values, value);
}

/* The classes s matches, a 1 or a 0 for each class in order. */
static const char *reached(const struct tree_classes *tc,
			   const struct tree_selector *s)
{
	static char out[64];
	struct tree_work w = MANY;
	__u64 reach[64];

	ASSERT_TRUE(tc->n < (int)sizeof(out));
	ASSERT_EQ(tree_classes_reach(tc, s, reach, &w), 0);
	for (int c = 0; c < tc->n; c++)
		out[c] = reach[c / 64] & 1ULL << (c % 64) ? '1' : '0';
	out[tc->n] = '\0';
	return out;
}

static void the_wildcard_matches_every_class_and_the_last(void)
{
	const struct tree_selector *sel[2];
	struct tree_selector every = {}, build = {};
	struct tree_classes tc;
	struct tree_work w = MANY;

	sel[0] = &every;
	ASSERT_EQ(tree_classes_init(&tc, sel, 1, &w), 0);
	EXPECT_EQ(tc.n, 2);
	EXPECT_STREQ(reached(&tc, &every), "11");
	tree_classes_free(&tc);
	/* A node without a build ID is in the class of none. */
	tree_test_value(&build.kernel_build_id, &build.n_kernel_build_id, "a");
	sel[1] = &build;
	ASSERT_EQ(tree_classes_init(&tc, sel, 2, &w), 0);
	EXPECT_STREQ(reached(&tc, &build), "010");
	EXPECT_STREQ(reached(&tc, &every), "111");
	tree_classes_free(&tc);
	tree_selector_free(&build);
}

/* The machines named, after the class of every other one. */
static void a_class_of_each_machine_and_one_of_the_rest(void)
{
	struct tree_selector x86 = {}, others = {};
	const struct tree_selector *sel[] = { &x86, &others };
	struct tree_classes tc;
	struct tree_work w = MANY;

	tree_test_value(&x86.architecture, &x86.n_architecture, "x86_64");
	tree_test_value(&others.architecture, &others.n_architecture, "aarch64");
	tree_test_value(&others.architecture, &others.n_architecture, "riscv64");
	ASSERT_EQ(tree_classes_init(&tc, sel, 2, &w), 0);
	EXPECT_EQ(tc.n, 5);
	EXPECT_STREQ(reached(&tc, &x86), "01000");
	EXPECT_STREQ(reached(&tc, &others), "00110");
	tree_classes_free(&tc);
	tree_selector_free(&x86);
	tree_selector_free(&others);
}

/* A release is in the class of the longest prefix it continues. */
static void a_class_of_each_release_prefix(void)
{
	struct tree_selector p61 = {}, p610 = {}, p615 = {};
	const struct tree_selector *sel[] = { &p61, &p610, &p615 };
	struct tree_classes tc;
	struct tree_work w = MANY;

	tree_test_value(&p61.kernel_release_prefix, &p61.n_kernel_release_prefix, "6.1");
	tree_test_value(&p610.kernel_release_prefix, &p610.n_kernel_release_prefix, "6.10");
	tree_test_value(&p615.kernel_release_prefix, &p615.n_kernel_release_prefix, "6.1.5");
	ASSERT_EQ(tree_classes_init(&tc, sel, 3, &w), 0);
	EXPECT_EQ(tc.n, 5);
	EXPECT_STREQ(reached(&tc, &p61), "01010");
	EXPECT_STREQ(reached(&tc, &p610), "00100");
	EXPECT_STREQ(reached(&tc, &p615), "00010");
	tree_classes_free(&tc);
	tree_selector_free(&p61);
	tree_selector_free(&p610);
	tree_selector_free(&p615);
}

/*
 * Each label key and each kconfig option is a field of its own, the
 * first named counting fastest: label role (none, web, db), label site
 * (none, east), option role (none, web).
 */
static void a_field_of_each_key(void)
{
	struct tree_selector web = {}, db_east = {}, option = {};
	const struct tree_selector *sel[] = { &web, &db_east, &option };
	struct tree_classes tc;
	struct tree_work w = MANY;

	pair(&web.labels, &web.n_labels, "role", "web");
	pair(&db_east.labels, &db_east.n_labels, "role", "db");
	pair(&db_east.labels, &db_east.n_labels, "site", "east");
	pair(&option.kconfig, &option.n_kconfig, "role", "web");
	ASSERT_EQ(tree_classes_init(&tc, sel, 3, &w), 0);
	EXPECT_EQ(tc.n, 13);
	EXPECT_STREQ(reached(&tc, &web), "0100100100100");
	EXPECT_STREQ(reached(&tc, &db_east), "0000010000010");
	EXPECT_STREQ(reached(&tc, &option), "0000001111110");
	tree_classes_free(&tc);
	tree_selector_free(&web);
	tree_selector_free(&db_east);
	tree_selector_free(&option);
}

/* Eleven keys of one value make 2,049 classes, twelve 4,097. */
static void more_than_the_most_classes_are_refused(void)
{
	const struct tree_selector *sel[1];
	struct tree_selector s = {};
	struct tree_classes tc;
	struct tree_work w = MANY;
	char key[8];

	sel[0] = &s;
	for (int k = 0; k < 11; k++) {
		ASSERT_TRUE(strsprintf(key, sizeof(key), "k%d", k) >= 0);
		pair(&s.labels, &s.n_labels, key, "1");
	}
	ASSERT_EQ(tree_classes_init(&tc, sel, 1, &w), 0);
	EXPECT_EQ(tc.n, 2049);
	tree_classes_free(&tc);
	pair(&s.labels, &s.n_labels, "k11", "1");
	EXPECT_EQ(tree_classes_init(&tc, sel, 1, &w), -E2BIG);
	EXPECT_FALSE(w.out);
	tree_selector_free(&s);
}

/* (2 + 1)^2 * (4 + 1) * (6 + 1) * (12 + 1) = 4095. */
static void the_largest_class_table_has_room_for_the_blind_node(void)
{
	struct tree_selector s = {};
	const struct tree_selector *sel[] = { &s };
	struct tree_selector_kv *kv;
	struct tree_classes tc;
	struct tree_work w = MANY;
	__u64 reach[TREE_CLASSES_MAX / 64];

	for (int i = 0; i < 2; i++) {
		tree_test_value(&s.kernel_release_prefix,
				&s.n_kernel_release_prefix, i ? "6.2" : "6.1");
		tree_test_value(&s.architecture, &s.n_architecture,
				i ? "aarch64" : "x86_64");
	}
	for (int i = 0; i < 4; i++) {
		char v[] = { (char)('a' + i), 0 };

		tree_test_value(&s.kernel_build_id, &s.n_kernel_build_id, v);
	}
	for (int i = 0; i < 2; i++) {
		ASSERT_EQ(tree_selector_kv_add(&s.labels, &s.n_labels,
					       TREE_MAX_LABELS, &kv), 0);
		set(kv->key, sizeof(kv->key), i ? "tier" : "site");
		for (int j = 0; j < (i ? 12 : 6); j++) {
			char v[] = { (char)('a' + j), 0 };

			tree_test_value(&kv->values, &kv->n_values, v);
		}
	}
	ASSERT_EQ(tree_classes_init(&tc, sel, 1, &w), 0);
	EXPECT_EQ(tc.n, TREE_CLASSES_MAX);
	EXPECT_EQ(tree_classes_words(&tc), ARRAY_SIZE(reach));
	ASSERT_EQ(tree_classes_reach(&tc, &s, reach, &w), 0);
	EXPECT_FALSE(reach[ARRAY_SIZE(reach) - 1] & (1ULL << 63));
	EXPECT_TRUE(reach[ARRAY_SIZE(reach) - 1] & (1ULL << 62));
	tree_classes_free(&tc);
	tree_selector_free(&s);
}

static void classes_past_the_work_are_refused(void)
{
	struct tree_selector s = {};
	const struct tree_selector *sel[] = { &s };
	struct tree_classes tc;
	struct tree_work w = { .left = 0 };

	tree_test_value(&s.architecture, &s.n_architecture, "x86_64");
	tree_test_value(&s.architecture, &s.n_architecture, "aarch64");
	EXPECT_EQ(tree_classes_init(&tc, sel, 1, &w), -E2BIG);
	EXPECT_TRUE(w.out);
	tree_selector_free(&s);
}

static const struct unit_case cases[] = {
	UNIT_CASE(the_wildcard_matches_every_class_and_the_last),
	UNIT_CASE(a_class_of_each_machine_and_one_of_the_rest),
	UNIT_CASE(a_class_of_each_release_prefix),
	UNIT_CASE(a_field_of_each_key),
	UNIT_CASE(more_than_the_most_classes_are_refused),
	UNIT_CASE(the_largest_class_table_has_room_for_the_blind_node),
	UNIT_CASE(classes_past_the_work_are_refused),
	{}
};

UNIT_SUITE(tree_classes, cases);

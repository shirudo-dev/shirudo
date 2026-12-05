// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "image_list.h"
#include "permission.h"
#include "unit.h"

#define ROOT_A "41d7c9a05e3b8f12c6a4097de1b25f83a07c6e9d54f1b2380ac7e65d9013bf4e"
#define ROOT_B "8c1f0b6e2a94d7735be0c41a9f62d3078e5ab94c1d20f6a7b3c85e11490dfa26"
#define ROOT_C "f3a09b4d1e7c25860b9d4f61a2c8e57d30b6f18a4c9e2d75b1068f3ac47e59d2"
#define ROOT_A_UPPER \
	"41D7C9A05E3B8F12C6A4097DE1B25F83A07C6E9D54F1B2380AC7E65D9013BF4E"
#define HEAD "{\"format\":\"shirudo.images.v1\",\"images\":["
#define IMAGE(name, root) "{\"name\":\"" name "\",\"root_hash\":\"" root "\"}"

static int parse(const char *json, struct image_list *list)
{
	return image_list_parse(json, strlen(json), list);
}

static void images_keep_their_order_names_and_roots(void)
{
	static const __u8 root_b[4] = { 0x8c, 0x1f, 0x0b, 0x6e };
	struct image_list list;

	ASSERT_EQ(parse(HEAD IMAGE("storage", ROOT_A) ","
			IMAGE("node-agent-2", ROOT_B) "]}", &list), 0);
	ASSERT_EQ(list.n, 2);
	EXPECT_STREQ(list.images[0].name, "storage");
	EXPECT_EQ(list.images[0].root_hash[0], 0x41);
	EXPECT_EQ(list.images[0].root_hash[31], 0x4e);
	EXPECT_STREQ(list.images[1].name, "node-agent-2");
	EXPECT_MEMEQ(list.images[1].root_hash, root_b, sizeof(root_b));
}

static void an_image_may_be_marked_external(void)
{
	struct image_list list;

	ASSERT_EQ(parse(HEAD "{\"name\":\"extension\",\"external\":true,"
			"\"root_hash\":\"" ROOT_A "\"},"
			IMAGE("storage", ROOT_B) ","
			"{\"name\":\"other\",\"root_hash\":\"" ROOT_C "\","
			"\"external\":false}]}", &list), 0);
	ASSERT_EQ(list.n, 3);
	EXPECT_TRUE(list.images[0].external);
	EXPECT_FALSE(list.images[1].external);
	EXPECT_FALSE(list.images[2].external);
}

static void external_takes_a_boolean_alone(void)
{
	struct image_list list;

	EXPECT_EQ(parse(HEAD "{\"name\":\"extension\",\"external\":\"true\","
			"\"root_hash\":\"" ROOT_A "\"}]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD "{\"name\":\"extension\",\"external\":1,"
			"\"root_hash\":\"" ROOT_A "\"}]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD "{\"name\":\"extension\",\"external\":true,"
			"\"external\":false,\"root_hash\":\"" ROOT_A "\"}]}",
			&list), -EINVAL);
	EXPECT_EQ(list.n, 0);
}

#define PROGRAMS(name, programs) \
	"{\"name\":\"" name "\",\"root_hash\":\"" ROOT_A "\"," \
	"\"programs\":" programs "}"

static void a_path_is_granted_permissions(void)
{
	struct image_list list;

	ASSERT_EQ(parse(HEAD PROGRAMS("packaged",
				      "{\"/usr/bin/tool\":[\"bpf\"],"
				      "\"/usr/libexec/helper\":"
				      "[\"device-mapper\",\"bpf\"]}") ","
			IMAGE("storage", ROOT_B) "]}", &list), 0);
	ASSERT_EQ(list.n, 2);
	ASSERT_EQ(list.images[0].n_programs, 2);
	EXPECT_STREQ(list.images[0].programs[0].path, "/usr/bin/tool");
	EXPECT_EQ(list.images[0].programs[0].permissions, PERMISSION_BPF);
	EXPECT_STREQ(list.images[0].programs[1].path, "/usr/libexec/helper");
	EXPECT_EQ(list.images[0].programs[1].permissions, PERMISSIONS_ALL);
	EXPECT_EQ(list.images[1].n_programs, 0);
	ASSERT_EQ(parse(HEAD PROGRAMS("packaged", "{}") "]}", &list), 0);
	EXPECT_EQ(list.images[0].n_programs, 0);
}

static void a_grant_needs_a_path_inside_the_image_and_known_names(void)
{
	static const char *const programs[] = {
		"{\"usr/bin/tool\":[\"bpf\"]}",
		"{\"/\":[\"bpf\"]}",
		"{\"\":[\"bpf\"]}",
		"{\"/usr//tool\":[\"bpf\"]}",
		"{\"/usr/bin/\":[\"bpf\"]}",
		"{\"/usr/../tool\":[\"bpf\"]}",
		"{\"/usr/./tool\":[\"bpf\"]}",
		"{\"/usr/bin/tool\":[]}",
		"{\"/usr/bin/tool\":[\"tracing\"]}",
		"{\"/usr/bin/tool\":[\"bpf\",\"bpf\"]}",
		"{\"/usr/bin/tool\":[\"bpf device-mapper\"]}",
		"{\"/usr/bin/tool\":\"bpf\"}",
		"{\"/usr/bin/tool\":[1]}",
		"[\"/usr/bin/tool\"]",
	};
	char json[512];
	struct image_list list;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(programs); i++) {
		ASSERT_TRUE(snprintf(json, sizeof(json), HEAD
				     "{\"name\":\"packaged\",\"root_hash\":\""
				     ROOT_A "\",\"programs\":%s}]}",
				     programs[i]) < (int)sizeof(json));
		EXPECT_EQ(parse(json, &list), -EINVAL);
	}
	EXPECT_EQ(parse(HEAD PROGRAMS("packaged",
				      "{\"/usr/bin/tool\":[\"bpf\"],"
				      "\"/usr/bin/tool\":[\"device-mapper\"]}")
			"]}", &list), -EEXIST);
	EXPECT_EQ(list.n, 0);
}

static void a_path_is_bounded_in_length_and_depth(void)
{
	char path[IMAGE_PROGRAM_PATH_MAX + 1];
	size_t i;

	memset(path, 'a', sizeof(path));
	path[0] = '/';
	EXPECT_TRUE(image_program_path_valid(path, IMAGE_PROGRAM_PATH_MAX - 1));
	EXPECT_FALSE(image_program_path_valid(path, IMAGE_PROGRAM_PATH_MAX));
	EXPECT_FALSE(image_program_path_valid(path, 1));
	for (i = 0; i < 2 * IMAGE_PROGRAM_PATH_DEPTH + 2; i += 2)
		path[i] = '/';
	EXPECT_TRUE(image_program_path_valid(path,
					     2 * IMAGE_PROGRAM_PATH_DEPTH));
	EXPECT_FALSE(image_program_path_valid(path,
					      2 * IMAGE_PROGRAM_PATH_DEPTH + 2));
	EXPECT_TRUE(image_program_path_valid("/usr/bin/..tool", 15));
	EXPECT_TRUE(image_program_path_valid("/.hidden", 8));
}

static void the_programs_of_an_image_are_bounded(void)
{
	static char json[IMAGE_LIST_MAX_BYTES];
	struct image_list list;
	size_t len, i;
	int n;

	n = snprintf(json, sizeof(json), HEAD
		     "{\"name\":\"packaged\",\"root_hash\":\"" ROOT_A
		     "\",\"programs\":{");
	len = n;
	for (i = 0; i <= IMAGE_ENTRY_PROGRAMS_MAX; i++) {
		n = snprintf(json + len, sizeof(json) - len,
			     "%s\"/usr/bin/tool-%zu\":[\"bpf\"]", i ? "," : "",
			     i);
		ASSERT_TRUE(n > 0 && (size_t)n < sizeof(json) - len - 8);
		len += n;
		if (i == IMAGE_ENTRY_PROGRAMS_MAX - 1) {
			memcpy(json + len, "}}]}", 5);
			ASSERT_EQ(parse(json, &list), 0);
			EXPECT_EQ(list.images[0].n_programs,
				  IMAGE_ENTRY_PROGRAMS_MAX);
		}
	}
	memcpy(json + len, "}}]}", 5);
	EXPECT_EQ(parse(json, &list), -E2BIG);
}

static void lists_differ_by_what_they_grant(void)
{
	static struct image_list a, b, c, d;

	ASSERT_EQ(parse(HEAD PROGRAMS("packaged",
				      "{\"/usr/bin/tool\":[\"bpf\"],"
				      "\"/usr/bin/other\":[\"device-mapper\"]}")
			"]}", &a), 0);
	ASSERT_EQ(parse(HEAD PROGRAMS("packaged",
				      "{\"/usr/bin/other\":[\"device-mapper\"],"
				      "\"/usr/bin/tool\":[\"bpf\"]}")
			"]}", &b), 0);
	ASSERT_EQ(parse(HEAD PROGRAMS("packaged",
				      "{\"/usr/bin/tool\":[\"device-mapper\"],"
				      "\"/usr/bin/other\":[\"device-mapper\"]}")
			"]}", &c), 0);
	ASSERT_EQ(parse(HEAD PROGRAMS("packaged",
				      "{\"/usr/bin/tool\":[\"bpf\"]}")
			"]}", &d), 0);
	EXPECT_TRUE(image_list_equal(&a, &b));
	EXPECT_FALSE(image_list_equal(&a, &c));
	EXPECT_FALSE(image_list_equal(&a, &d));
	EXPECT_FALSE(image_list_equal(&d, &a));
}

static void an_empty_list_is_valid(void)
{
	struct image_list list;

	ASSERT_EQ(parse(HEAD "]}", &list), 0);
	EXPECT_EQ(list.n, 0);
}

static void the_format_may_follow_the_images(void)
{
	struct image_list list;

	ASSERT_EQ(parse("{\"images\":[" IMAGE("storage", ROOT_A) "],"
			"\"format\":\"shirudo.images.v1\"}", &list), 0);
	EXPECT_EQ(list.n, 1);
}

static void another_or_no_format_is_refused(void)
{
	struct image_list list;

	EXPECT_EQ(parse("{\"format\":\"shirudo.images.v2\",\"images\":[]}",
			&list), -EINVAL);
	EXPECT_EQ(parse("{\"format\":\"shirudo.images.v10\",\"images\":[]}",
			&list), -EINVAL);
	EXPECT_EQ(parse("{\"images\":[]}", &list), -EINVAL);
	EXPECT_EQ(parse("{\"format\":\"shirudo.images.v1\"}", &list), -EINVAL);
	EXPECT_EQ(parse("[]", &list), -EINVAL);
	EXPECT_EQ(parse("", &list), -EINVAL);
}

static void an_image_needs_a_valid_name_and_root(void)
{
	struct image_list list;

	EXPECT_EQ(parse(HEAD "{\"name\":\"storage\"}]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD "{\"root_hash\":\"" ROOT_A "\"}]}", &list),
		  -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("Storage", ROOT_A) "]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("", ROOT_A) "]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("a/b", ROOT_A) "]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("0123456789012345678901234567890a", ROOT_A)
			"]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("storage", "41d7") "]}", &list), -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("storage", ROOT_A "00") "]}", &list),
		  -EINVAL);
	EXPECT_EQ(parse(HEAD IMAGE("storage", ROOT_A_UPPER) "]}", &list),
		  -EINVAL);
	EXPECT_EQ(parse(HEAD "\"storage\"]}", &list), -EINVAL);
	EXPECT_EQ(list.n, 0);
}

static void a_name_or_root_listed_twice_is_refused(void)
{
	struct image_list list;

	EXPECT_EQ(parse(HEAD IMAGE("storage", ROOT_A) ","
			IMAGE("storage", ROOT_B) "]}", &list), -EEXIST);
	EXPECT_EQ(parse(HEAD IMAGE("storage", ROOT_A) ","
			IMAGE("other", ROOT_A) "]}", &list), -EEXIST);
	EXPECT_EQ(list.n, 0);
}

static void the_list_and_its_size_are_bounded(void)
{
	static char json[IMAGE_LIST_MAX_BYTES + 2];
	struct image_list list;
	size_t len, i;
	int n;

	len = strlen(HEAD);
	memcpy(json, HEAD, len);
	for (i = 0; i <= IMAGE_PROGRAMS_MAX; i++) {
		n = snprintf(json + len, sizeof(json) - len,
			     "%s{\"name\":\"image-%zu\",\"root_hash\":\"%062d%02zx\"}",
			     i ? "," : "", i, 0, i);
		ASSERT_TRUE(n > 0 && (size_t)n < sizeof(json) - len);
		len += n;
		if (i == IMAGE_PROGRAMS_MAX - 1) {
			memcpy(json + len, "]}", 3);
			ASSERT_EQ(parse(json, &list), 0);
			EXPECT_EQ(list.n, IMAGE_PROGRAMS_MAX);
		}
	}
	memcpy(json + len, "]}", 3);
	EXPECT_EQ(parse(json, &list), -E2BIG);
	memset(json, ' ', sizeof(json) - 1);
	json[sizeof(json) - 1] = 0;
	EXPECT_EQ(parse(json, &list), -E2BIG);
}

static void lists_are_equal_in_any_order(void)
{
	static struct image_list a, b, c, d;

	ASSERT_EQ(parse(HEAD IMAGE("storage", ROOT_A) ","
			IMAGE("other", ROOT_B) "]}", &a), 0);
	ASSERT_EQ(parse(HEAD IMAGE("other", ROOT_B) ","
			IMAGE("storage", ROOT_A) "]}", &b), 0);
	ASSERT_EQ(parse(HEAD IMAGE("storage", ROOT_B) ","
			IMAGE("other", ROOT_A) "]}", &c), 0);
	ASSERT_EQ(parse(HEAD IMAGE("storage", ROOT_A) "]}", &d), 0);
	EXPECT_TRUE(image_list_equal(&a, &a));
	EXPECT_TRUE(image_list_equal(&a, &b));
	EXPECT_FALSE(image_list_equal(&a, &c));
	EXPECT_FALSE(image_list_equal(&a, &d));
	EXPECT_FALSE(image_list_equal(&d, &a));
}

static void lists_differ_by_who_maps_an_image(void)
{
	static struct image_list a, b, c;

	ASSERT_EQ(parse(HEAD IMAGE("storage", ROOT_A) "]}", &a), 0);
	ASSERT_EQ(parse(HEAD "{\"name\":\"storage\",\"external\":true,"
			"\"root_hash\":\"" ROOT_A "\"}]}", &b), 0);
	ASSERT_EQ(parse(HEAD "{\"name\":\"storage\",\"external\":false,"
			"\"root_hash\":\"" ROOT_A "\"}]}", &c), 0);
	EXPECT_FALSE(image_list_equal(&a, &b));
	EXPECT_FALSE(image_list_equal(&b, &a));
	EXPECT_TRUE(image_list_equal(&b, &b));
	EXPECT_TRUE(image_list_equal(&a, &c));
}

#define ROOT_1 "1111111111111111111111111111111111111111111111111111111111111111"
#define ROOT_2 "2222222222222222222222222222222222222222222222222222222222222222"
#define ROOT_3 "3333333333333333333333333333333333333333333333333333333333333333"
#define ONE(name, root) "{\"name\":\"" name "\",\"root_hash\":\"" root "\"}"
#define LIST(images) "{\"format\":\"shirudo.images.v1\",\"images\":[" images "]}"

static void a_merge_keeps_both_lists_images(void)
{
	static struct image_list first, second;
	const struct image_list_entry *clash = NULL;

	ASSERT_EQ(parse(LIST(ONE("release", ROOT_1)), &first), 0);
	ASSERT_EQ(parse(LIST(ONE("deployment", ROOT_2) "," ONE("other", ROOT_3)),
			&second), 0);
	ASSERT_EQ(image_list_merge(&first, &second, &clash), 0);
	ASSERT_EQ(first.n, 3);
	EXPECT_STREQ(first.images[0].name, "release");
	EXPECT_STREQ(first.images[1].name, "deployment");
	EXPECT_STREQ(first.images[2].name, "other");
	EXPECT_EQ(first.images[2].root_hash[0], 0x33);
	EXPECT_TRUE(!clash);
}

static void a_merge_refuses_a_name_or_root_of_the_first_list(void)
{
	static struct image_list first, second;
	const struct image_list_entry *clash = NULL;

	ASSERT_EQ(parse(LIST(ONE("release", ROOT_1)), &first), 0);
	ASSERT_EQ(parse(LIST(ONE("other", ROOT_3) "," ONE("release", ROOT_2)),
			&second), 0);
	EXPECT_EQ(image_list_merge(&first, &second, &clash), -EEXIST);
	ASSERT_TRUE(clash);
	EXPECT_STREQ(clash->name, "release");
	EXPECT_EQ(first.n, 1);
	clash = NULL;
	ASSERT_EQ(parse(LIST(ONE("renamed", ROOT_1)), &second), 0);
	EXPECT_EQ(image_list_merge(&first, &second, &clash), -EEXIST);
	ASSERT_TRUE(clash);
	EXPECT_STREQ(clash->name, "renamed");
	EXPECT_EQ(first.n, 1);
}

static void a_merge_is_bounded_like_one_list(void)
{
	static struct image_list first, second;
	const struct image_list_entry *clash = NULL;
	size_t i;

	ASSERT_EQ(parse(LIST(ONE("release", ROOT_1)), &first), 0);
	ASSERT_EQ(parse(LIST(ONE("deployment", ROOT_2)), &second), 0);
	/* Fifteen more of the first list's, which no document has to hold. */
	for (i = 1; i < IMAGE_PROGRAMS_MAX; i++) {
		first.images[i] = first.images[0];
		first.images[i].name[0] = (char)('a' + i);
		first.images[i].root_hash[0] = (__u8)(0x40 + i);
	}
	first.n = IMAGE_PROGRAMS_MAX;
	EXPECT_EQ(image_list_merge(&first, &second, &clash), -E2BIG);
	EXPECT_EQ(first.n, IMAGE_PROGRAMS_MAX);
	first.n = IMAGE_PROGRAMS_MAX - 1;
	EXPECT_EQ(image_list_merge(&first, &second, &clash), 0);
	EXPECT_EQ(first.n, IMAGE_PROGRAMS_MAX);
}

static void a_list_takes_what_it_can_and_says_why_it_left_the_rest(void)
{
	static struct image_list first, second;
	struct image_list_left left[IMAGE_PROGRAMS_MAX] = {};
	size_t i;

	ASSERT_EQ(parse(LIST(ONE("release", ROOT_1)), &first), 0);
	/* A name of the first list, a new image, a root of the first list. */
	ASSERT_EQ(parse(LIST(ONE("release", ROOT_2) "," ONE("other", ROOT_3)),
			&second), 0);
	ASSERT_EQ(image_list_take(&first, &second, false, left), 1);
	EXPECT_STREQ(left[0].image->name, "release");
	EXPECT_EQ(left[0].why, IMAGE_LIST_NAME);
	EXPECT_TRUE(left[0].held == &first.images[0]);
	ASSERT_EQ(first.n, 2);
	EXPECT_EQ(first.images[0].root_hash[0], 0x11);
	EXPECT_STREQ(first.images[1].name, "other");
	ASSERT_EQ(parse(LIST(ONE("renamed", ROOT_1)), &second), 0);
	ASSERT_EQ(image_list_take(&first, &second, false, left), 1);
	EXPECT_STREQ(left[0].image->name, "renamed");
	EXPECT_EQ(left[0].why, IMAGE_LIST_ROOT);
	EXPECT_STREQ(left[0].held->name, "release");
	EXPECT_EQ(first.n, 2);
	/* A full list takes nothing more, and a clash is still told as one. */
	for (i = 2; i < IMAGE_PROGRAMS_MAX; i++) {
		first.images[i] = first.images[0];
		first.images[i].name[0] = (char)('a' + i);
		first.images[i].root_hash[0] = (__u8)(0x40 + i);
	}
	first.n = IMAGE_PROGRAMS_MAX;
	ASSERT_EQ(parse(LIST(ONE("late", ROOT_2) "," ONE("other", ROOT_2)),
			&second), -EEXIST);
	ASSERT_EQ(parse(LIST(ONE("late", ROOT_2)), &second), 0);
	ASSERT_EQ(image_list_take(&first, &second, false, left), 1);
	EXPECT_STREQ(left[0].image->name, "late");
	EXPECT_EQ(left[0].why, IMAGE_LIST_FULL);
	EXPECT_TRUE(!left[0].held);
	ASSERT_EQ(parse(LIST(ONE("other", ROOT_2)), &second), 0);
	ASSERT_EQ(image_list_take(&first, &second, false, left), 1);
	EXPECT_EQ(left[0].why, IMAGE_LIST_NAME);
	EXPECT_EQ(first.n, IMAGE_PROGRAMS_MAX);
}

#define SHIPPED(name, root) \
	"{\"name\":\"" name "\",\"root_hash\":\"" root "\",\"external\":true}"

static void a_list_can_take_external_images_alone(void)
{
	static struct image_list list, more;
	struct image_list_left left[IMAGE_PROGRAMS_MAX] = {};

	memset(&list, 0, sizeof(list));
	ASSERT_EQ(parse(LIST(ONE("cached", ROOT_1) "," SHIPPED("shipped", ROOT_2)),
			&more), 0);
	ASSERT_EQ(image_list_take(&list, &more, true, left), 1);
	EXPECT_STREQ(left[0].image->name, "cached");
	EXPECT_EQ(left[0].why, IMAGE_LIST_INTERNAL);
	ASSERT_EQ(list.n, 1);
	EXPECT_STREQ(list.images[0].name, "shipped");
	EXPECT_TRUE(list.images[0].external);
	ASSERT_EQ(image_list_take(&list, &more, false, left), 1);
	EXPECT_STREQ(left[0].image->name, "shipped");
	EXPECT_EQ(left[0].why, IMAGE_LIST_NAME);
	ASSERT_EQ(list.n, 2);
	EXPECT_STREQ(list.images[1].name, "cached");
}

/*
 * The format names every key. A misspelt one would else be read past in
 * silence, and the image be taken as one that the cache has to hold.
 */
static void a_key_the_format_does_not_define_is_refused(void)
{
	static struct image_list list;

	EXPECT_EQ(parse(LIST("{\"name\":\"agent\",\"root_hash\":\"" ROOT_1
			     "\",\"externl\":true}"), &list), -EINVAL);
	EXPECT_EQ(list.n, 0);
	EXPECT_EQ(parse("{\"format\":\"shirudo.images.v1\",\"images\":["
			ONE("agent", ROOT_1) "],\"image\":[]}", &list),
		  -EINVAL);
	EXPECT_EQ(list.n, 0);
	EXPECT_EQ(parse("{\"comment\":{\"images\":[{\"name\":1}]},"
			"\"format\":\"shirudo.images.v1\",\"images\":[]}",
			&list), -EINVAL);
	/* A path of the programs is no key of the format, and any text. */
	EXPECT_EQ(parse(LIST("{\"name\":\"agent\",\"root_hash\":\"" ROOT_1
			     "\",\"programs\":{\"/usr/bin/name\":[\"bpf\"]}}"),
			&list), 0);
	EXPECT_EQ(list.n, 1);
}

/* A list in use loses the image with such a key, and nothing else. */
static void a_list_in_use_leaves_out_the_image_with_such_a_key(void)
{
	static struct image_list list, left;
	const char *text = LIST(SHIPPED("first", ROOT_1) ","
				"{\"name\":\"second\",\"root_hash\":\"" ROOT_2
				"\",\"externl\":true},"
				SHIPPED("third", ROOT_3));
	bool stray = true;

	ASSERT_EQ(image_list_parse_tolerant(text, strlen(text), &list, &left,
					    &stray), 0);
	EXPECT_TRUE(!stray);
	ASSERT_EQ(list.n, 2);
	EXPECT_STREQ(list.images[0].name, "first");
	EXPECT_STREQ(list.images[1].name, "third");
	ASSERT_EQ(left.n, 1);
	EXPECT_STREQ(left.images[0].name, "second");
	EXPECT_TRUE(!left.images[0].external);
	text = "{\"format\":\"shirudo.images.v1\",\"image\":[],\"images\":["
	       ONE("agent", ROOT_1) "]}";
	ASSERT_EQ(image_list_parse_tolerant(text, strlen(text), &list, &left,
					    &stray), 0);
	EXPECT_TRUE(stray);
	EXPECT_EQ(list.n, 1);
	EXPECT_EQ(left.n, 0);
	/* What is no list is none to either reader. */
	text = LIST("{\"name\":\"agent\",\"root_hash\":\"11\",\"externl\":true}");
	EXPECT_EQ(image_list_parse_tolerant(text, strlen(text), &list, &left,
					    &stray), -EINVAL);
	EXPECT_EQ(list.n, 0);
}

static const struct unit_case cases[] = {
	UNIT_CASE(images_keep_their_order_names_and_roots),
	UNIT_CASE(an_image_may_be_marked_external),
	UNIT_CASE(external_takes_a_boolean_alone),
	UNIT_CASE(a_path_is_granted_permissions),
	UNIT_CASE(a_grant_needs_a_path_inside_the_image_and_known_names),
	UNIT_CASE(a_path_is_bounded_in_length_and_depth),
	UNIT_CASE(the_programs_of_an_image_are_bounded),
	UNIT_CASE(lists_differ_by_what_they_grant),
	UNIT_CASE(an_empty_list_is_valid),
	UNIT_CASE(the_format_may_follow_the_images),
	UNIT_CASE(another_or_no_format_is_refused),
	UNIT_CASE(an_image_needs_a_valid_name_and_root),
	UNIT_CASE(a_name_or_root_listed_twice_is_refused),
	UNIT_CASE(the_list_and_its_size_are_bounded),
	UNIT_CASE(lists_are_equal_in_any_order),
	UNIT_CASE(lists_differ_by_who_maps_an_image),
	UNIT_CASE(a_merge_keeps_both_lists_images),
	UNIT_CASE(a_merge_refuses_a_name_or_root_of_the_first_list),
	UNIT_CASE(a_merge_is_bounded_like_one_list),
	UNIT_CASE(a_list_takes_what_it_can_and_says_why_it_left_the_rest),
	UNIT_CASE(a_list_can_take_external_images_alone),
	UNIT_CASE(a_key_the_format_does_not_define_is_refused),
	UNIT_CASE(a_list_in_use_leaves_out_the_image_with_such_a_key),
	{}
};

UNIT_SUITE(image_list, cases);

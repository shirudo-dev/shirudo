// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#include <bpf/btf.h>

#include <shirudo/byteorder.h>
#include <shirudo/string.h>

#include "upatch.h"
#include "upatch_rodata.h"
#include "unit.h"

#define CORPUS "fuzz/corpus/"

/* make -C testing runs from testing/, and by hand from the top of the tree. */
static __u8 *read_corpus(const char *name, size_t *len)
{
	static __u8 buf[1 << 16];
	char path[PATH_MAX];
	FILE *f;

	ASSERT_TRUE(strsprintf(path, sizeof(path), CORPUS "%s", name) > 0);
	f = fopen(path, "r");
	if (!f) {
		ASSERT_TRUE(strsprintf(path, sizeof(path), "testing/" CORPUS "%s", name) > 0);
		f = fopen(path, "r");
	}
	ASSERT_TRUE(f);
	*len = fread(buf, 1, sizeof(buf), f);
	fclose(f);
	return buf;
}

static void expect_no_vars(const struct rodata_vars *vars)
{
	EXPECT_TRUE(!vars->vars && !vars->nr);
}

static void the_variables_of_rodata_come_by_name(void)
{
	struct rodata_vars vars;
	struct upatch u;
	struct btf *btf;
	size_t len;
	__u8 *buf;

	buf = read_corpus("rodata/struct", &len);
	ASSERT_EQ(upatch_open_memory(buf, len, &u), 0);
	ASSERT_EQ(upatch_btf(&u, &btf), 0);
	ASSERT_EQ(upatch_rodata_vars(&u, btf, &vars), 0);
	ASSERT_UEQ(vars.nr, 2);
	EXPECT_STREQ(vars.vars[0].name, "fuzz_limits");
	EXPECT_UEQ(vars.vars[0].size, 16);
	EXPECT_UEQ(get_le32(vars.vars[0].bytes), 7);
	EXPECT_TRUE(vars.vars[0].bytes >= buf && vars.vars[0].bytes + 16 <= buf + len);
	EXPECT_STREQ(vars.vars[1].name, "fuzz_mask");
	EXPECT_UEQ(vars.vars[1].size, 8);
	upatch_rodata_vars_free(&vars);
	expect_no_vars(&vars);
	upatch_btf_free(btf);
	upatch_close(&u);
}

static void a_name_two_variables_have_names_neither(void)
{
	static const char one[] = "fuzz_limits", other[] = "fuzz_mask\0\0";
	struct rodata_vars vars;
	struct upatch u;
	struct btf *btf;
	size_t len;
	__u8 *buf, *name;

	BUILD_BUG_ON(sizeof(one) != sizeof(other));
	buf = read_corpus("rodata/struct", &len);
	name = memmem(buf, len, one, sizeof(one));
	ASSERT_TRUE(name);
	memcpy(name, other, sizeof(other));
	ASSERT_EQ(upatch_open_memory(buf, len, &u), 0);
	ASSERT_EQ(upatch_btf(&u, &btf), 0);
	ASSERT_EQ(upatch_rodata_vars(&u, btf, &vars), 0);
	EXPECT_UEQ(vars.nr, 0);
	upatch_rodata_vars_free(&vars);
	upatch_btf_free(btf);
	upatch_close(&u);
}

static void a_upatch_without_a_loader_has_no_btf(void)
{
	struct upatch u;
	struct btf *btf;
	size_t len;
	__u8 *buf;

	buf = read_corpus("upatch/java", &len);
	ASSERT_EQ(upatch_open_memory(buf, len, &u), 0);
	EXPECT_EQ(upatch_btf(&u, &btf), -ENOENT);
	EXPECT_TRUE(!btf);
	upatch_close(&u);
}

static const char *type_name(const struct btf *btf, __u32 id)
{
	const struct btf_type *t = btf__type_by_id(btf, id);

	return t ? btf__name_by_offset(btf, t->name_off) : NULL;
}

static void the_types_of_a_map_come_by_the_name_the_kernel_keeps(void)
{
	__u32 key = 0, value = 0;
	struct upatch u;
	struct btf *btf;
	size_t len;
	__u8 *buf;

	buf = read_corpus("rodata/map-types", &len);
	ASSERT_EQ(upatch_open_memory(buf, len, &u), 0);
	ASSERT_EQ(upatch_btf(&u, &btf), 0);

	ASSERT_EQ(upatch_btf_map_types(btf, "rules", &key, &value), 0);
	EXPECT_STREQ(type_name(btf, key), "peer");
	EXPECT_STREQ(type_name(btf, value), "rule");
	ASSERT_EQ(upatch_btf_map_types(btf, "by_index", &key, &value), 0);
	EXPECT_STREQ(type_name(btf, key), "__u32");
	EXPECT_STREQ(type_name(btf, value), "__s64");
	EXPECT_EQ(btf__resolve_size(btf, key), 4);
	EXPECT_EQ(btf__resolve_size(btf, value), 8);

	key = 1;
	value = 1;
	ASSERT_EQ(upatch_btf_map_types(btf, "sized", &key, &value), 0);
	EXPECT_UEQ(key, 0);
	EXPECT_UEQ(value, 0);

	EXPECT_EQ(upatch_btf_map_types(btf, "absent", &key, &value), -ENOENT);
	EXPECT_EQ(upatch_btf_map_types(btf, "", &key, &value), -ENOENT);
	EXPECT_EQ(upatch_btf_map_types(btf, "long_named_map_", &key, &value), -ENOTUNIQ);
	EXPECT_EQ(upatch_btf_map_types(btf, "long_named_map_a", &key, &value), -ENOENT);
	EXPECT_EQ(upatch_btf_map_types(btf, "long_named_map", &key, &value), -ENOENT);
	upatch_btf_free(btf);
	upatch_close(&u);
}

static void a_upatch_without_maps_has_no_map_types(void)
{
	__u32 key, value;
	struct upatch u;
	struct btf *btf;
	size_t len;
	__u8 *buf;

	buf = read_corpus("rodata/struct", &len);
	ASSERT_EQ(upatch_open_memory(buf, len, &u), 0);
	ASSERT_EQ(upatch_btf(&u, &btf), 0);
	EXPECT_EQ(upatch_btf_map_types(btf, "rules", &key, &value), -ENOENT);
	upatch_btf_free(btf);
	upatch_close(&u);
}

static const struct unit_case cases[] = {
	UNIT_CASE(the_variables_of_rodata_come_by_name),
	UNIT_CASE(a_name_two_variables_have_names_neither),
	UNIT_CASE(a_upatch_without_a_loader_has_no_btf),
	UNIT_CASE(the_types_of_a_map_come_by_the_name_the_kernel_keeps),
	UNIT_CASE(a_upatch_without_maps_has_no_map_types),
	{}
};

UNIT_SUITE(upatch_rodata, cases);

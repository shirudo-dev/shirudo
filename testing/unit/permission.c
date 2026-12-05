// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include "permission.h"
#include "unit.h"

static int parse(const char *text, __u64 *permissions)
{
	return permissions_parse(text, strlen(text), permissions);
}

static void a_known_name_gives_its_bit(void)
{
	__u64 permissions = 0;

	ASSERT_EQ(parse("device-mapper", &permissions), 0);
	EXPECT_EQ(permissions, PERMISSION_DEVICE_MAPPER);
}

static void each_name_gives_its_own_bit(void)
{
	__u64 permissions = 0;

	ASSERT_EQ(parse("bpf", &permissions), 0);
	EXPECT_EQ(permissions, PERMISSION_BPF);
	EXPECT_EQ(PERMISSION_DEVICE_MAPPER & PERMISSION_BPF, 0);
	EXPECT_EQ(PERMISSIONS_ALL, PERMISSION_DEVICE_MAPPER | PERMISSION_BPF);
}

static void spaces_and_tabs_separate_names(void)
{
	__u64 permissions = 0;

	ASSERT_EQ(parse(" \tdevice-mapper\t ", &permissions), 0);
	EXPECT_EQ(permissions, PERMISSION_DEVICE_MAPPER);
	ASSERT_EQ(parse("bpf \tdevice-mapper", &permissions), 0);
	EXPECT_EQ(permissions, PERMISSIONS_ALL);
	ASSERT_EQ(parse("device-mapper bpf", &permissions), 0);
	EXPECT_EQ(permissions, PERMISSIONS_ALL);
}

static void no_name_is_refused(void)
{
	__u64 permissions = 7;

	EXPECT_EQ(parse("", &permissions), -EINVAL);
	EXPECT_EQ(parse(" \t", &permissions), -EINVAL);
	EXPECT_EQ(permissions, 7);
}

static void an_unknown_name_is_refused(void)
{
	__u64 permissions = 7;

	EXPECT_EQ(parse("device-mapper dm-verity", &permissions), -EINVAL);
	EXPECT_EQ(parse("device-mappe", &permissions), -EINVAL);
	EXPECT_EQ(parse("device-mapperx", &permissions), -EINVAL);
	EXPECT_EQ(parse("Device-Mapper", &permissions), -EINVAL);
	EXPECT_EQ(parse("device-mapper,device-mapper", &permissions), -EINVAL);
	EXPECT_EQ(parse("device-mapper,bpf", &permissions), -EINVAL);
	EXPECT_EQ(parse("bp", &permissions), -EINVAL);
	EXPECT_EQ(parse("bpf2", &permissions), -EINVAL);
	EXPECT_EQ(parse("BPF", &permissions), -EINVAL);
	EXPECT_EQ(permissions, 7);
}

static void a_name_given_twice_is_refused(void)
{
	__u64 permissions = 7;

	EXPECT_EQ(parse("device-mapper device-mapper", &permissions), -EINVAL);
	EXPECT_EQ(parse("bpf device-mapper bpf", &permissions), -EINVAL);
	EXPECT_EQ(permissions, 7);
}

static void only_the_length_given_is_read(void)
{
	__u64 permissions = 0;

	ASSERT_EQ(permissions_parse("device-mapper unknown", 13, &permissions),
		  0);
	EXPECT_EQ(permissions, PERMISSION_DEVICE_MAPPER);
}

static const struct unit_case cases[] = {
	UNIT_CASE(a_known_name_gives_its_bit),
	UNIT_CASE(each_name_gives_its_own_bit),
	UNIT_CASE(spaces_and_tabs_separate_names),
	UNIT_CASE(no_name_is_refused),
	UNIT_CASE(an_unknown_name_is_refused),
	UNIT_CASE(a_name_given_twice_is_refused),
	UNIT_CASE(only_the_length_given_is_read),
	{}
};

UNIT_SUITE(permission, cases);

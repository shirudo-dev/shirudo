// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include "java_agent.h"
#include "paths.h"
#include "unit.h"

static void agent_path_is_its_jar(void)
{
	char path[64];

	ASSERT_EQ(java_agent_path("rasp", path, sizeof(path)), 0);
	EXPECT_STREQ(path, JAVA_DIR "/rasp.jar");
	EXPECT_EQ(java_agent_path("rasp", path, 8), -ENAMETOOLONG);
}

static void index_names_the_agent_and_each_shield_in_order(void)
{
	static const __u8 agent[UPATCH_PAYLOAD_HASH_LEN] = { 0x01, [31] = 0xff };
	static const struct java_shield shields[] = {
		{ .name = "java-base64", .payload = { 0xab } },
		{ .name = "java-sql-inj", .payload = { [31] = 0x01 } },
	};
	char out[512];
	int len;

	len = java_index_format(agent, shields, ARRAY_SIZE(shields), out, sizeof(out));
	EXPECT_STREQ(out, "shirudo-java-index 1\n"
		     "agent 01000000000000000000000000000000000000000000000000000000000000ff\n"
		     "shield java-base64 ab00000000000000000000000000000000000000000000000000000000000000\n"
		     "shield java-sql-inj 0000000000000000000000000000000000000000000000000000000000000001\n");
	EXPECT_EQ(len, (int)strlen(out));
	len = java_index_format(agent, shields, 0, out, sizeof(out));
	EXPECT_STREQ(out, "shirudo-java-index 1\n"
		     "agent 01000000000000000000000000000000000000000000000000000000000000ff\n");
	EXPECT_EQ(len, (int)strlen(out));
}

static void index_says_when_a_held_shield_was_loaded(void)
{
	static const __u8 agent[UPATCH_PAYLOAD_HASH_LEN] = {};
	static const struct java_shield shields[] = {
		{ .name = "a", .payload = { 0xab }, .held_at = 4711 },
		{ .name = "b", .payload = { 0xcd } },
	};
	char out[512];
	int len;

	len = java_index_format(agent, shields, ARRAY_SIZE(shields), out, sizeof(out));
	EXPECT_STREQ(out, "shirudo-java-index 1\n"
		     "agent 0000000000000000000000000000000000000000000000000000000000000000\n"
		     "shield a ab00000000000000000000000000000000000000000000000000000000000000 4711\n"
		     "shield b cd00000000000000000000000000000000000000000000000000000000000000\n");
	EXPECT_EQ(len, (int)strlen(out));
}

#define HOLD_HEX "ab00000000000000000000000000000000000000000000000000000000000000"
#define HOLD_NO_TICK HOLD_HEX " "

static void hold_reads_back_for_its_payload_alone(void)
{
	static const __u8 payload[UPATCH_PAYLOAD_HASH_LEN] = { 0xab };
	static const __u8 other[UPATCH_PAYLOAD_HASH_LEN] = { 0xcd };
	__u64 tick = 1;
	char line[128];
	int len;

	len = java_hold_format(payload, 4711, line, sizeof(line));
	EXPECT_STREQ(line, HOLD_HEX " 4711\n");
	ASSERT_EQ(len, (int)strlen(line));
	ASSERT_EQ(java_hold_parse(line, (size_t)len, payload, &tick), 0);
	EXPECT_EQ(tick, 4711);
	/* What a load that failed left does not hold the next payload. */
	ASSERT_EQ(java_hold_parse(line, (size_t)len, other, &tick), 0);
	EXPECT_EQ(tick, 0);
	EXPECT_EQ(java_hold_format(payload, 4711, line, (size_t)len), -E2BIG);
}

static void malformed_hold_is_refused(void)
{
	static const char *const lines[] = {
		"", "\n", HOLD_HEX, HOLD_HEX "\n", HOLD_NO_TICK "\n", HOLD_HEX " 0\n",
		HOLD_HEX " 12", HOLD_HEX " 1x\n", HOLD_HEX " -1\n", HOLD_HEX "  1\n",
		HOLD_HEX " 1234567890123456789\n",
		"zb00000000000000000000000000000000000000000000000000000000000000 1\n",
	};
	static const __u8 payload[UPATCH_PAYLOAD_HASH_LEN] = { 0xab };
	__u64 tick;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(lines); i++)
		EXPECT_EQ(java_hold_parse(lines[i], strlen(lines[i]), payload, &tick),
			  -EINVAL);
}

/* An index cut short would leave out a shield the target has loaded. */
static void index_that_does_not_fit_is_refused(void)
{
	static const __u8 agent[UPATCH_PAYLOAD_HASH_LEN] = {};
	static const struct java_shield shields[] = { { .name = "a" } };
	char out[256];
	int full;

	full = java_index_format(agent, shields, 1, out, sizeof(out));
	ASSERT_TRUE(full > 0);
	EXPECT_EQ(java_index_format(agent, shields, 1, out, (size_t)full), -E2BIG);
	EXPECT_EQ(java_index_format(agent, shields, 1, out, 4), -E2BIG);
}

static void options_name_the_agent_with_the_index_digest(void)
{
	static const char digest[] =
		"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
	char out[256];
	int len;

	len = java_tool_options(digest, out, sizeof(out));
	EXPECT_STREQ(out, "JAVA_TOOL_OPTIONS=\"${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }"
		     "-javaagent:" JAVA_DIR "/java-agent.jar=2:shirudo.agent="
		     "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"\n");
	EXPECT_EQ(len, (int)strlen(out));
	EXPECT_EQ(java_tool_options(digest, out, (size_t)len), -E2BIG);
}

static void agent_without_archive_is_not_loaded(void)
{
	EXPECT_FALSE(java_agent_loaded("shirudo-unit-no-such-upatch"));
}

static const struct unit_case cases[] = {
	UNIT_CASE(agent_path_is_its_jar),
	UNIT_CASE(index_names_the_agent_and_each_shield_in_order),
	UNIT_CASE(index_says_when_a_held_shield_was_loaded),
	UNIT_CASE(hold_reads_back_for_its_payload_alone),
	UNIT_CASE(malformed_hold_is_refused),
	UNIT_CASE(index_that_does_not_fit_is_refused),
	UNIT_CASE(options_name_the_agent_with_the_index_digest),
	UNIT_CASE(agent_without_archive_is_not_loaded),
	{}
};

UNIT_SUITE(java_agent, cases);

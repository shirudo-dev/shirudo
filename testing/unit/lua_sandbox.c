// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <lua.h>

#include <shirudo/string.h>

#include "lua_sandbox.h"
#include "unit.h"

static int run(struct lua_sandbox *sb, const char *source)
{
	return lua_sandbox_load(sb, source, strlen(source), "=unit");
}

static bool raised(struct lua_sandbox *sb, const char *message)
{
	const char *got = lua_tostring(sb->L, -1);

	return got && str_contains(got, message);
}

static void a_chunk_leaves_its_result(void)
{
	struct lua_sandbox sb;

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	ASSERT_EQ(run(&sb, "return 6 * 7"), 0);
	EXPECT_EQ(lua_tointeger(sb.L, -1), 42);
	lua_sandbox_close(&sb);
}

static void bytecode_is_refused(void)
{
	static const char chunk[] = "\x1bLJ\x02\x00";
	struct lua_sandbox sb;

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	EXPECT_EQ(lua_sandbox_load(&sb, chunk, sizeof(chunk) - 1, "=unit"),
		  -EINVAL);
	lua_sandbox_close(&sb);
}

static void the_instruction_limit_names_the_script(void)
{
	struct lua_sandbox sb;

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	ASSERT_EQ(run(&sb, "while true do end"), -EINVAL);
	EXPECT_TRUE(raised(&sb, "unit instruction limit exceeded"));
	lua_sandbox_close(&sb);
}

static void a_protected_call_does_not_outlive_the_limit(void)
{
	struct lua_sandbox sb;

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	ASSERT_EQ(run(&sb, "pcall(function() while true do end end) "
		      "return 1"), -EINVAL);
	EXPECT_TRUE(raised(&sb, "unit instruction limit exceeded"));
	lua_sandbox_close(&sb);
}

static void the_memory_limit_ends_an_allocation(void)
{
	struct lua_sandbox sb;

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	EXPECT_EQ(run(&sb, "return string.rep('x', 64 * 1024 * 1024)"),
		  -EINVAL);
	lua_sandbox_close(&sb);
}

static void what_reaches_the_system_is_gone(void)
{
	static const char *const gone[] = {
		"io", "os", "package", "require", "debug", "jit", "ffi",
		"dofile", "loadfile", "load", "loadstring", "module",
		"collectgarbage", "newproxy", "xpcall", "print",
		"string.find", "string.match", "string.gmatch", "string.gsub",
	};
	struct lua_sandbox sb;
	char source[64];
	size_t i;

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	for (i = 0; i < ARRAY_SIZE(gone); i++) {
		ASSERT_TRUE(strsprintf(source, sizeof(source), "return %s == nil",
				       gone[i]) > 0);
		ASSERT_EQ(run(&sb, source), 0);
		UNIT_CHECK(0, lua_toboolean(sb.L, -1), "%s is reachable", gone[i]);
		lua_pop(sb.L, 1);
	}
	lua_sandbox_close(&sb);
}

/* A budget one state spent must not end, or pay for, the other's run. */
static void each_state_has_its_own_budget(void)
{
	struct lua_sandbox first, second;

	ASSERT_EQ(lua_sandbox_open(&first, "first"), 0);
	ASSERT_EQ(lua_sandbox_open(&second, "second"), 0);
	ASSERT_EQ(run(&second, "while true do end"), -EINVAL);
	EXPECT_TRUE(raised(&second, "second instruction limit exceeded"));
	EXPECT_EQ(run(&first, "return 1"), 0);
	EXPECT_EQ(run(&second, "return 1"), -EINVAL);
	lua_sandbox_close(&second);
	lua_sandbox_close(&first);
}

/* What a host function does for input it hands the script. */
static int grant_two_million(lua_State *L)
{
	struct lua_sandbox *sb;
	void *ud;

	lua_getallocf(L, &ud);
	sb = ud;
	lua_sandbox_grant(sb, 2000000);
	return 0;
}

#define TWO_MILLION_STEPS	"for i = 1, 2000000 do end "

static void a_grant_pays_for_more_instructions(void)
{
	struct lua_sandbox sb;

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	lua_register(sb.L, "grant", grant_two_million);
	EXPECT_EQ(run(&sb, "grant() " TWO_MILLION_STEPS "return 1"), 0);
	EXPECT_EQ(run(&sb, TWO_MILLION_STEPS "return 1"), -EINVAL);
	EXPECT_TRUE(raised(&sb, "unit instruction limit exceeded"));
	lua_sandbox_close(&sb);

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	EXPECT_EQ(run(&sb, TWO_MILLION_STEPS "return 1"), -EINVAL);
	lua_sandbox_close(&sb);
}

static void a_spent_budget_takes_no_grant(void)
{
	struct lua_sandbox sb;

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	lua_register(sb.L, "grant", grant_two_million);
	EXPECT_EQ(run(&sb, "pcall(function() while true do end end) "
			   "pcall(grant) return 1"), -EINVAL);
	EXPECT_TRUE(raised(&sb, "unit instruction limit exceeded"));
	lua_sandbox_grant(&sb, 2000000);
	EXPECT_EQ(run(&sb, "return 1"), -EINVAL);
	lua_sandbox_close(&sb);
}

static void a_grant_does_not_overflow_the_budget(void)
{
	struct lua_sandbox sb;

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	lua_sandbox_grant(&sb, UINT64_MAX);
	lua_sandbox_grant(&sb, UINT64_MAX);
	EXPECT_TRUE(sb.insns_left > 0);
	EXPECT_EQ(run(&sb, TWO_MILLION_STEPS "return 1"), 0);
	lua_sandbox_close(&sb);
}

static void a_deadline_ends_a_script_within_its_budget(void)
{
	struct lua_sandbox sb;

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	EXPECT_EQ(lua_sandbox_time_left(&sb), -1);
	lua_sandbox_deadline(&sb, 60);
	EXPECT_TRUE(lua_sandbox_time_left(&sb) > 0);
	EXPECT_TRUE(lua_sandbox_time_left(&sb) <= 60000);
	EXPECT_EQ(run(&sb, "for i = 1, 100000 do end return 1"), 0);
	lua_sandbox_deadline(&sb, 0);
	EXPECT_EQ(lua_sandbox_time_left(&sb), 0);
	EXPECT_EQ(run(&sb, "pcall(function() for i = 1, 100000 do end end) "
			   "return 1"), -EINVAL);
	EXPECT_TRUE(raised(&sb, "unit ran past its deadline"));
	EXPECT_TRUE(sb.insns_left > 0);
	lua_sandbox_close(&sb);
}

/*
 * A library function runs for as long as its arguments make it, and so
 * does an instruction that joins two strings: neither a script of a few
 * instructions with a call nor a short loop without one gets past.
 */
static void a_deadline_is_read_at_a_call_and_every_few_instructions(void)
{
	struct lua_sandbox sb;

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	EXPECT_EQ(run(&sb, "return #tostring(1)"), 0);
	lua_sandbox_deadline(&sb, 0);
	EXPECT_EQ(run(&sb, "return #tostring(1)"), -EINVAL);
	EXPECT_TRUE(raised(&sb, "unit ran past its deadline"));
	lua_sandbox_close(&sb);
	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	lua_sandbox_deadline(&sb, 0);
	EXPECT_EQ(run(&sb, "local n = 0 for i = 1, 200 do n = n + i end "
			   "return n"), -EINVAL);
	EXPECT_TRUE(raised(&sb, "unit ran past its deadline"));
	lua_sandbox_close(&sb);
}

static void a_slot_reads_only_its_bytes(void)
{
	static const __u8 bytes[] = { 0x01, 0x02, 0x03, 0x04, 'a', 'b', 0, 'c' };
	struct lua_sandbox sb;

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	lua_push_slot(sb.L, bytes, sizeof(bytes));
	lua_setglobal(sb.L, "slot");
	ASSERT_EQ(run(&sb, "return slot:u8(3) == 4 and slot:u16(0) == 0x0201 "
		      "and slot:u32(0) == 0x04030201 "
		      "and slot:cstring(4, 4) == 'ab' "
		      "and slot:u8(8) == 0 and slot:u16(7) == 0 "
		      "and slot:u32(5) == 0 and slot:u8(-1) == 0 "
		      "and slot:cstring(8, 4) == ''"), 0);
	EXPECT_TRUE(lua_toboolean(sb.L, -1));
	lua_sandbox_close(&sb);
}

static const struct unit_case cases[] = {
	UNIT_CASE(a_chunk_leaves_its_result),
	UNIT_CASE(bytecode_is_refused),
	UNIT_CASE(the_instruction_limit_names_the_script),
	UNIT_CASE(a_protected_call_does_not_outlive_the_limit),
	UNIT_CASE(the_memory_limit_ends_an_allocation),
	UNIT_CASE(what_reaches_the_system_is_gone),
	UNIT_CASE(each_state_has_its_own_budget),
	UNIT_CASE(a_grant_pays_for_more_instructions),
	UNIT_CASE(a_spent_budget_takes_no_grant),
	UNIT_CASE(a_grant_does_not_overflow_the_budget),
	UNIT_CASE(a_deadline_ends_a_script_within_its_budget),
	UNIT_CASE(a_deadline_is_read_at_a_call_and_every_few_instructions),
	UNIT_CASE(a_slot_reads_only_its_bytes),
	{}
};

UNIT_SUITE(lua_sandbox, cases);

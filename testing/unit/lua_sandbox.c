// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <lua.h>

#include <shirudo/string.h>

#include "json.h"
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

struct emit_call {
	struct json_emit	*e;
	bool			otel;
};

static int emit_top(lua_State *L)
{
	struct emit_call *call = lua_touserdata(L, 1);

	lua_pushvalue(L, lua_upvalueindex(1));
	if (call->otel)
		lua_emit_otel(L, -1, call->e);
	else
		lua_emit_json(L, -1, call->e);
	return 0;
}

/* What the chunk returns, written into out: 0 or the emitter's error. */
static int emitted(const char *source, bool otel, char *out, size_t size)
{
	struct json_emit e = { .buf = out, .cap = size };
	struct emit_call call = { .e = &e, .otel = otel };
	struct lua_sandbox sb;
	int ret;

	out[0] = '\0';
	ret = lua_sandbox_open(&sb, "unit");
	if (ret)
		return ret;
	ret = run(&sb, source);
	if (!ret) {
		lua_pushcclosure(sb.L, emit_top, 1);
		lua_pushlightuserdata(sb.L, &call);
		ret = lua_pcall(sb.L, 1, 0, 0) ? -EIO : e.err;
	}
	lua_sandbox_close(&sb);
	return ret;
}

static void a_value_is_written_as_json_with_its_keys_sorted(void)
{
	char out[256];

	ASSERT_EQ(emitted("return { b = { 3, 'x', true }, a = 1.5, c = { z = 0, y = 'q' } }",
			  false, out, sizeof(out)), 0);
	EXPECT_STREQ(out, "{\"a\":1.5,\"b\":[3,\"x\",true],\"c\":{\"y\":\"q\",\"z\":0}}");
}

static void a_value_is_written_as_an_otlp_value_with_its_keys_sorted(void)
{
	char out[512];

	ASSERT_EQ(emitted("return { b = { 3 }, a = 'x' }", true, out,
			  sizeof(out)), 0);
	EXPECT_STREQ(out, "{\"kvlistValue\":{\"values\":["
		     "{\"key\":\"a\",\"value\":{\"stringValue\":\"x\"}},"
		     "{\"key\":\"b\",\"value\":{\"arrayValue\":{\"values\":["
		     "{\"intValue\":\"3\"}]}}}]}}");
}

static void a_value_neither_form_holds_is_refused(void)
{
	char out[256];

	EXPECT_EQ(emitted("return { f = function() end }", false, out, sizeof(out)),
		  -EINVAL);
	EXPECT_EQ(emitted("return { f = function() end }", true, out, sizeof(out)),
		  -EINVAL);
	EXPECT_EQ(emitted("return { [{}] = 1 }", false, out, sizeof(out)),
		  -EINVAL);
	EXPECT_EQ(emitted("return 1 / 0", true, out, sizeof(out)), -EINVAL);
}

static void tables_nest_to_a_bound(void)
{
	static const char nested[] =
		"local t = {} local top = t "
		"for i = 1, %d do t.t = {} t = t.t end return top";
	char source[160], out[4096];

	ASSERT_TRUE(strsprintf(source, sizeof(source), nested, 32) > 0);
	EXPECT_EQ(emitted(source, false, out, sizeof(out)), 0);
	ASSERT_TRUE(strsprintf(source, sizeof(source), nested, 33) > 0);
	EXPECT_EQ(emitted(source, false, out, sizeof(out)), -E2BIG);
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
	UNIT_CASE(a_value_is_written_as_json_with_its_keys_sorted),
	UNIT_CASE(a_value_is_written_as_an_otlp_value_with_its_keys_sorted),
	UNIT_CASE(a_value_neither_form_holds_is_refused),
	UNIT_CASE(tables_nest_to_a_bound),
	{}
};

UNIT_SUITE(lua_sandbox, cases);

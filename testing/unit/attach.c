// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include <lua.h>

#include <shirudo/string.h>

#include "unit.h"
#include "attach.h"
#include "attach_recording.h"
#include "elf_test.h"
#include "json.h"
#include "lua_sandbox.h"
#include "netlink_test.h"
#include "seal.h"
#include "upatch.h"
#include "upatch_test.h"
/* After netlink_test.h, whose kernel takes the allocator of libc. */
#include "malloc.h"

#define ONE_LINK	"{ links = { { program = 'xdp_main', ifindex = 7 } } }"

static const struct attach_program programs[] = {
	{ .name = "xdp_main", .section = "xdp.frags", .site = ATTACH_SITE_DEVICE },
	{ .name = "on_exec", .section = "kprobe" },
};

/* Whether the upatch of the next script shares the policy maps. */
static bool shares_policy = true;
/* The root the next script reads its files in. */
static int files_root = -1;

static int plan_of_sources(const struct attach_source *sources, __u32 nr,
			   struct attach_plan *plan)
{
	struct attach_script script = {
		.sources = sources,
		.nr_sources = nr,
		.entrypoint = "attach",
		.programs = programs,
		.nr_programs = ARRAY_SIZE(programs),
		.policy = shares_policy,
	};

	return attach_script_plan(files_root, &script, NULL, ATTACH_REASON_BOOT, plan);
}

static int plan_of(const char *text, struct attach_plan *plan)
{
	struct attach_source source = {
		.name = "unit.lua", .text = text, .len = strlen(text),
	};

	return plan_of_sources(&source, 1, plan);
}

/* The plan a function with this body returns. */
#define BODY(body)	"function attach(input) " body " end"

static int plan_returned(const char *value, struct attach_plan *plan)
{
	char text[1024];

	if (strsprintf(text, sizeof(text), BODY("return %s"), value) < 0)
		return -E2BIG;
	return plan_of(text, plan);
}

#define RODATA_UPATCH	"fuzz/corpus/rodata/struct"

static void a_script_reads_the_rodata_of_its_upatch(void)
{
	static const char text[] =
		BODY("local limits, mask = input.rodata.fuzz_limits, input.rodata.fuzz_mask "
		     "assert(limits:len() == 16 and limits:u32(0) == 7) "
		     "assert(mask:len() == 8 and input.rodata.absent == nil) "
		     "return { links = {} }");
	struct attach_source source = {
		.name = "unit.lua", .text = text, .len = sizeof(text) - 1,
	};
	struct attach_script script = {
		.sources = &source,
		.nr_sources = 1,
		.entrypoint = "attach",
		.programs = programs,
		.nr_programs = ARRAY_SIZE(programs),
	};
	struct attach_plan plan = {};
	struct upatch u;

	/* make -C testing runs from testing/, and by hand from the top of the tree. */
	if (upatch_open(RODATA_UPATCH, &u))
		ASSERT_EQ(upatch_open("testing/" RODATA_UPATCH, &u), 0);
	ASSERT_EQ(attach_script_plan(-1, &script, &u, ATTACH_REASON_BOOT, &plan), 0);
	attach_plan_free(&plan);
	upatch_close(&u);
}

static void a_script_without_a_upatch_reads_an_empty_rodata(void)
{
	struct attach_plan plan = {};

	ASSERT_EQ(plan_of(BODY("assert(type(input.rodata) == 'table') "
			       "assert(next(input.rodata) == nil) "
			       "return { links = {} }"), &plan), 0);
	attach_plan_free(&plan);
}

static void a_script_returns_its_plan(void)
{
	struct attach_plan plan = {};

	ASSERT_EQ(plan_returned("{ links = {"
				"{ program = 'xdp_main', ifindex = 9, on_refusal = 'fail' },"
				"{ program = 'xdp_main', ifindex = 3, on_refusal = 'skip' },"
				"{ program = 'xdp_main', ifindex = 2147483647 } } }",
				&plan), 0);
	ASSERT_UEQ(plan.nr_links, 3);
	EXPECT_UEQ(plan.links[0].program, 0);
	EXPECT_UEQ(plan.links[0].ifindex, 3);
	EXPECT_TRUE(plan.links[0].skip_refused);
	EXPECT_UEQ(plan.links[1].ifindex, 9);
	EXPECT_FALSE(plan.links[1].skip_refused);
	EXPECT_UEQ(plan.links[2].ifindex, 2147483647);
	EXPECT_FALSE(plan.links[2].skip_refused);
	attach_plan_free(&plan);
	EXPECT_UEQ(plan.nr_links, 0);

	ASSERT_EQ(plan_returned("{ links = {} }", &plan), 0);
	EXPECT_UEQ(plan.nr_links, 0);
	attach_plan_free(&plan);
}

static void the_script_reads_why_it_runs_and_its_programs(void)
{
	struct attach_plan plan = {};

	ASSERT_EQ(plan_of(BODY("local p = input.programs "
			       "assert(input.schema == 1 and input.reason == 'boot') "
			       "assert(#p == 2 and p[1].name == 'xdp_main') "
			       "assert(p[1].section == 'xdp.frags') "
			       "assert(p[2].name == 'on_exec' and p[2].section == 'kprobe') "
			       "return " ONE_LINK), &plan), 0);
	EXPECT_UEQ(plan.nr_links, 1);
	attach_plan_free(&plan);
}

static void sources_load_in_order_into_one_state(void)
{
	static const char library[] = "lib = { device = function() return 5 end }";
	static const char rule[] =
		BODY("return { links = { { program = 'xdp_main', ifindex = lib.device() } } }");
	struct attach_source sources[] = {
		{ .name = "lib.lua", .text = library, .len = sizeof(library) - 1 },
		{ .name = "rule.lua", .text = rule, .len = sizeof(rule) - 1 },
	};
	struct attach_plan plan = {};

	ASSERT_EQ(plan_of_sources(sources, 2, &plan), 0);
	ASSERT_UEQ(plan.nr_links, 1);
	EXPECT_UEQ(plan.links[0].ifindex, 5);
	attach_plan_free(&plan);

	EXPECT_EQ(plan_of_sources(&sources[1], 1, &plan), -EINVAL);
}

static void a_script_that_fails_returns_no_plan(void)
{
	static const char *const failing[] = {
		BODY("error('no rule') return " ONE_LINK),
		BODY("while true do end return " ONE_LINK),
		BODY("local t = {} while true do t[#t + 1] = string.rep('x', 1048576) .. #t end"),
		BODY("return " ONE_LINK) " syntax error",
		"function other(input) return " ONE_LINK " end",
		"attach = " ONE_LINK,
		"error('at load') " BODY("return " ONE_LINK),
	};
	struct attach_plan plan = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(failing); i++) {
		UNIT_CHECK(0, plan_of(failing[i], &plan) == -EINVAL,
			   "%s returned a plan", failing[i]);
		EXPECT_UEQ(plan.nr_links, 0);
		EXPECT_TRUE(!plan.links);
	}
}

static void a_plan_shirudo_cannot_carry_out_is_refused(void)
{
	static const char *const refused[] = {
		"nil",
		"7",
		"{}",
		"{ links = 1 }",
		"{ links = {}, uprobes = {} }",
		"{ links = {}, [1] = 2 }",
		"{ links = { 1 } }",
		"{ links = { [1] = { program = 'xdp_main', ifindex = 1 },"
		"            [3] = { program = 'xdp_main', ifindex = 3 } } }",
		"{ links = { { program = 'xdp_main', ifindex = 1 },"
		"            more = { program = 'xdp_main', ifindex = 3 } } }",
		"{ links = { { program = 'xdp_main', ifindex = 1, file = '/lib' } } }",
		"{ links = { { program = 'xdp_main', ifindex = 1, [1] = 2 } } }",
		"{ links = { { ifindex = 1 } } }",
		"{ links = { { program = 1, ifindex = 1 } } }",
		"{ links = { { program = 'xdp', ifindex = 1 } } }",
		"{ links = { { program = 'xdp_main\\0', ifindex = 1 } } }",
		"{ links = { { program = 'on_exec', ifindex = 1 } } }",
		"{ links = { { program = 'xdp_main' } } }",
		"{ links = { { program = 'xdp_main', ifindex = 0 } } }",
		"{ links = { { program = 'xdp_main', ifindex = -1 } } }",
		"{ links = { { program = 'xdp_main', ifindex = 1.5 } } }",
		"{ links = { { program = 'xdp_main', ifindex = '2' } } }",
		"{ links = { { program = 'xdp_main', ifindex = 2147483648 } } }",
		"{ links = { { program = 'xdp_main', ifindex = 0 / 0 } } }",
		"{ links = { { program = 'xdp_main', ifindex = 1, on_refusal = 'drop' } } }",
		"{ links = { { program = 'xdp_main', ifindex = 1, on_refusal = 1 } } }",
		"{ links = { { program = 'xdp_main', ifindex = 1, on_refusal = 'skip\\0' } } }",
		"{ links = { { program = 'xdp_main', ifindex = 4 },"
		"            { program = 'xdp_main', ifindex = 2 },"
		"            { program = 'xdp_main', ifindex = 4, on_refusal = 'skip' } } }",
		"setmetatable({}, { __index = function() return {} end })",
		"{ links = setmetatable({}, { __index = function()"
		"  return { program = 'xdp_main', ifindex = 1 } end }) , n = 1 }",
	};
	struct attach_plan plan = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(refused); i++) {
		UNIT_CHECK(0, plan_returned(refused[i], &plan) == -EINVAL,
			   "%s is a plan", refused[i]);
		EXPECT_TRUE(!plan.links);
	}
}

static void a_plan_names_the_entries_its_maps_need(void)
{
	struct attach_plan plan = {}, bare = {};

	ASSERT_EQ(plan_returned("{ links = {}, maps = {"
				"{ map = 'node_addrs', key = '\\2\\0', value = 'b' },"
				"{ map = 'dev_cfg', key = 'k', value = '' },"
				"{ map = 'node_addrs', key = '\\1', value = 'a\\0c' },"
				"{ map = 'node_addrs', key = '\\2', value = 'c' } } }",
				&plan), 0);
	ASSERT_UEQ(plan.nr_maps, 2);
	EXPECT_STREQ(plan.maps[0].name, "dev_cfg");
	ASSERT_UEQ(plan.maps[0].nr_entries, 1);
	EXPECT_UEQ(plan.maps[0].entries[0].key_len, 1);
	EXPECT_UEQ(plan.maps[0].entries[0].value_len, 0);
	EXPECT_STREQ(plan.maps[1].name, "node_addrs");
	ASSERT_UEQ(plan.maps[1].nr_entries, 3);
	EXPECT_UEQ(plan.maps[1].entries[0].key_len, 1);
	EXPECT_MEMEQ(plan.maps[1].entries[0].key, "\1", 1);
	EXPECT_UEQ(plan.maps[1].entries[0].value_len, 3);
	EXPECT_MEMEQ(plan.maps[1].entries[0].value, "a\0c", 3);
	EXPECT_MEMEQ(plan.maps[1].entries[1].key, "\2", 1);
	EXPECT_MEMEQ(plan.maps[1].entries[1].value, "c", 1);
	EXPECT_UEQ(plan.maps[1].entries[2].key_len, 2);
	EXPECT_MEMEQ(plan.maps[1].entries[2].value, "b", 1);
	EXPECT_TRUE(attach_map_find(&plan.maps[1], "\2\0", 2) ==
		    &plan.maps[1].entries[2]);
	EXPECT_TRUE(attach_map_find(&plan.maps[1], "\2", 1) ==
		    &plan.maps[1].entries[1]);
	EXPECT_TRUE(!attach_map_find(&plan.maps[1], "\3", 1));
	EXPECT_TRUE(!attach_map_find(&plan.maps[0], "\1", 1));
	attach_plan_free(&plan);

	ASSERT_EQ(plan_returned("{ links = {}, maps = {} }", &plan), 0);
	EXPECT_UEQ(plan.nr_maps, 0);
	EXPECT_UEQ(plan.nr_entries, 0);
	attach_plan_free(&plan);
	ASSERT_EQ(plan_returned(ONE_LINK, &bare), 0);
	EXPECT_UEQ(bare.nr_maps, 0);
	EXPECT_TRUE(!bare.maps);
	attach_plan_free(&bare);
}

/*
 * The entries are held until the function returns and weakly from then
 * on, and the garbage the script leaves makes the collector finish a
 * cycle while the plan is read.
 */
static void a_list_of_entries_with_weak_values_is_read_whole(void)
{
	static const char text[] =
		"keep = {}\n"
		"function attach(input)\n"
		"	for i = 1, 80000 do keep[i] = {} end\n"
		"	local hold, list = {}, setmetatable({}, { __mode = 'v' })\n"
		"	for i = 1, 600 do\n"
		"		local e = { map = 'm', key = tostring(i), value = 'v' }\n"
		"		hold[i] = e\n"
		"		list[i] = e\n"
		"	end\n"
		"	local low, dropped, prev = gcinfo(), false, gcinfo()\n"
		"	for i = 1, 30000 do\n"
		"		local junk = string.rep(tostring(i), 512)\n"
		"		local now = gcinfo()\n"
		"		if now < prev - 64 then\n"
		"			dropped = true\n"
		"			low = now\n"
		"		end\n"
		"		if dropped then\n"
		"			if now < low then low = now end\n"
		"			if now > low + 2048 then break end\n"
		"		end\n"
		"		prev = now\n"
		"	end\n"
		"	local big = string.rep('z', 6 * 1024 * 1024)\n"
		"	return { links = {}, maps = list }\n"
		"end\n";
	struct attach_plan plan = {};

	ASSERT_EQ(plan_of(text, &plan), 0);
	EXPECT_UEQ(plan.nr_entries, 600);
	attach_plan_free(&plan);
}

static void map_entries_shirudo_cannot_write_are_refused(void)
{
	static const char *const refused[] = {
		"{ links = {}, maps = 1 }",
		"{ links = {}, maps = { 1 } }",
		"{ links = {}, maps = { m = { map = 'm', key = 'k', value = 'v' } } }",
		"{ links = {}, maps = { [2] = { map = 'm', key = 'k', value = 'v' } } }",
		"{ links = {}, maps = { { key = 'k', value = 'v' } } }",
		"{ links = {}, maps = { { map = 1, key = 'k', value = 'v' } } }",
		"{ links = {}, maps = { { map = '', key = 'k', value = 'v' } } }",
		"{ links = {}, maps = { { map = '.rodata', key = 'k', value = 'v' } } }",
		"{ links = {}, maps = { { map = 'a/b', key = 'k', value = 'v' } } }",
		"{ links = {}, maps = { { map = 'm\\0', key = 'k', value = 'v' } } }",
		"{ links = {}, maps = { { map = '0123456789abcdef', key = 'k', value = 'v' } } }",
		"{ links = {}, maps = { { map = 'm', value = 'v' } } }",
		"{ links = {}, maps = { { map = 'm', key = 'k' } } }",
		"{ links = {}, maps = { { map = 'm', key = 1, value = 'v' } } }",
		"{ links = {}, maps = { { map = 'm', key = 'k', value = 2 } } }",
		"{ links = {}, maps = { { map = 'm', key = 'k', value = {} } } }",
		"{ links = {}, maps = { { map = 'm', key = 'k', value = 'v', flags = 1 } } }",
		"{ links = {}, maps = { { map = 'm', key = 'k', value = 'v' },"
		"                      { map = 'n', key = 'k', value = 'v' },"
		"                      { map = 'm', key = 'k', value = 'w' } } }",
		("{ links = {}, maps = setmetatable({}, { __index = function()"
		 "  return { map = 'm', key = 'k', value = 'v' } end }), n = 1 }"),
	};
	struct attach_plan plan = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(refused); i++) {
		UNIT_CHECK(0, plan_returned(refused[i], &plan) == -EINVAL,
			   "%s is a plan", refused[i]);
		EXPECT_TRUE(!plan.maps);
		EXPECT_TRUE(!plan.entries);
	}
	ASSERT_EQ(plan_returned("{ links = {}, maps = {"
				"{ map = '0123456789abcde', key = 'k', value = 'v' } } }",
				&plan), 0);
	EXPECT_STREQ(plan.maps[0].name, "0123456789abcde");
	attach_plan_free(&plan);
}

#define TYPED_UPATCH	"fuzz/corpus/rodata/map-types"

/* The plan with these map entries, for the upatch of testing/fixtures/map-types.bpf.c. */
static int typed_plan(const char *entries, struct attach_plan *plan)
{
	struct attach_source source = { .name = "unit.lua" };
	struct attach_script script = {
		.sources = &source,
		.nr_sources = 1,
		.entrypoint = "attach",
		.programs = programs,
		.nr_programs = ARRAY_SIZE(programs),
	};
	char text[1024];
	struct upatch u;
	int ret;

	ret = strsprintf(text, sizeof(text),
			 BODY("return { links = {}, maps = { %s } }"), entries);
	if (ret < 0)
		return -E2BIG;
	source.text = text;
	source.len = (size_t)ret;
	/* make -C testing runs from testing/, and by hand from the top of the tree. */
	if (upatch_open(TYPED_UPATCH, &u))
		ASSERT_EQ(upatch_open("testing/" TYPED_UPATCH, &u), 0);
	ret = attach_script_plan(-1, &script, &u, ATTACH_REASON_BOOT, plan);
	upatch_close(&u);
	return ret;
}

/* The one entry a typed plan of these entries has. */
static const struct attach_map_entry *typed_entry(const char *entries,
						  struct attach_plan *plan)
{
	UNIT_CHECK(1, !typed_plan(entries, plan), "%s is no plan", entries);
	ASSERT_UEQ(plan->nr_entries, 1);
	return &plan->entries[0];
}

static void a_plan_encodes_what_is_no_string_by_the_types_of_its_map(void)
{
	static const __u8 rule[112] = {
		0xff, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
		0x01, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
		0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
		'u', 'p', 'l', 'i', 'n', 'k', 0x00, 0x00,
		0x50, 0x00, 0xbb, 0x01, 0x00, 0x00,
		192, 168, 0, 1, 0x35, 0x00, 0, 0, 0, 0, 0x00, 0x00,
		0x00, 0x00, 'a', 'b', 'c',
	};
	const struct attach_map_entry *entry;
	struct attach_plan plan = {};

	entry = typed_entry("{ map = 'by_index', key = 7, value = -2 }", &plan);
	ASSERT_UEQ(entry->key_len, 4);
	EXPECT_MEMEQ(entry->key, "\7\0\0\0", 4);
	ASSERT_UEQ(entry->value_len, 8);
	EXPECT_MEMEQ(entry->value, "\xfe\xff\xff\xff\xff\xff\xff\xff", 8);
	attach_plan_free(&plan);

	entry = typed_entry("{ map = 'routes', value = 'VERD',"
			    "  key = { prefixlen = 24, addr = { 10, 0, 1 } } }", &plan);
	ASSERT_UEQ(entry->key_len, 8);
	EXPECT_MEMEQ(entry->key, "\x18\0\0\0\x0a\0\1\0", 8);
	EXPECT_MEMEQ(entry->value, "VERD", 4);
	attach_plan_free(&plan);

	entry = typed_entry("{ map = 'tags', key = 'eth0\\0\\0\\0\\0',"
			    "  value = { { 1, 2 }, { 3 } } }", &plan);
	ASSERT_UEQ(entry->value_len, 8);
	EXPECT_MEMEQ(entry->value, "\1\0\2\0\3\0\0\0", 8);
	attach_plan_free(&plan);

	entry = typed_entry("{ map = 'rules', key = { addr = '\\10\\0\\0\\1', port = 443 },"
			    "  value = { u8 = 255, s8 = -128, u16 = 65535, s32 = -1,"
			    "    u64 = '18446744073709551615', s64 = '-9223372036854775808',"
			    "    on = true, verdict = 7, level = 'LEVEL_LOW', span = 'SPAN_LONG',"
			    "    label = 'uplink', ports = { 80, 443 }, ident = { name = 'abc' },"
			    "    peers = { { addr = { 192, 168, 0, 1 }, port = 53 } } } }", &plan);
	ASSERT_UEQ(entry->key_len, 6);
	EXPECT_MEMEQ(entry->key, "\x0a\0\0\1\xbb\1", 6);
	ASSERT_UEQ(entry->value_len, sizeof(rule));
	EXPECT_MEMEQ(entry->value, rule, sizeof(rule));
	attach_plan_free(&plan);
}

static void a_table_leaves_what_it_does_not_name_zero(void)
{
	static const __u8 zeros[112];
	const struct attach_map_entry *entry;
	struct attach_plan plan = {};

	entry = typed_entry("{ map = 'rules', key = {}, value = {} }", &plan);
	ASSERT_UEQ(entry->key_len, 6);
	EXPECT_MEMEQ(entry->key, zeros, 6);
	ASSERT_UEQ(entry->value_len, sizeof(zeros));
	EXPECT_MEMEQ(entry->value, zeros, sizeof(zeros));
	attach_plan_free(&plan);

	entry = typed_entry("{ map = 'rules', key = { port = 1 },"
			    "  value = { on = false, verdict = 'VERDICT_PASS',"
			    "            label = '', ports = {}, ident = {} } }", &plan);
	EXPECT_MEMEQ(entry->key, "\0\0\0\0\1\0", 6);
	EXPECT_MEMEQ(entry->value, zeros, sizeof(zeros));
	attach_plan_free(&plan);
}

static void a_whole_number_goes_in_when_its_type_holds_it(void)
{
	static const char *const taken[] = {
		"{ map = 'by_index', key = 4294967295, value = 9007199254740991 }",
		"{ map = 'rules', key = {}, value = { s64 = '-9223372036854775808' } }",
		"{ map = 'rules', key = {}, value = { s64 = '9223372036854775807', s32 = '-0' } }",
		"{ map = 'rules', key = {}, value = { s8 = 127, u8 = 0, level = -2147483648 } }",
		"{ map = 'rules', key = {}, value = { span = '18446744073709551615' } }",
		"{ map = 'routes', key = {}, value = 4294967295 }",
		"{ map = 'routes', key = {}, value = 'drop' }",
	};
	static const char *const refused[] = {
		"{ map = 'by_index', key = 4294967296, value = 0 }",
		"{ map = 'by_index', key = -1, value = 0 }",
		"{ map = 'by_index', key = 1.5, value = 0 }",
		"{ map = 'by_index', key = 0/0, value = 0 }",
		"{ map = 'by_index', key = 1/0, value = 0 }",
		"{ map = 'by_index', key = true, value = 0 }",
		"{ map = 'by_index', key = {}, value = 0 }",
		"{ map = 'by_index', key = function() end, value = 0 }",
		"{ map = 'by_index', key = 0, value = 9007199254740992 }",
		"{ map = 'by_index', key = 0, value = -9007199254740992 }",
		"{ map = 'rules', key = {}, value = { u64 = '18446744073709551616' } }",
		"{ map = 'rules', key = {}, value = { u64 = '-1' } }",
		"{ map = 'rules', key = {}, value = { u64 = '' } }",
		"{ map = 'rules', key = {}, value = { u64 = '-' } }",
		"{ map = 'rules', key = {}, value = { u64 = '0x10' } }",
		"{ map = 'rules', key = {}, value = { u64 = ' 1' } }",
		"{ map = 'rules', key = {}, value = { s64 = '9223372036854775808' } }",
		"{ map = 'rules', key = {}, value = { s64 = '-9223372036854775809' } }",
		"{ map = 'rules', key = {}, value = { s8 = 128 } }",
		"{ map = 'rules', key = {}, value = { s8 = -129 } }",
		"{ map = 'rules', key = {}, value = { u8 = 256 } }",
		"{ map = 'rules', key = {}, value = { u16 = 65536 } }",
		"{ map = 'rules', key = {}, value = { s32 = 2147483648 } }",
		"{ map = 'rules', key = {}, value = { on = 1 } }",
		"{ map = 'rules', key = {}, value = { on = 'true' } }",
		"{ map = 'rules', key = {}, value = { u8 = true } }",
		"{ map = 'rules', key = {}, value = { verdict = 'VERDICT_NONE' } }",
		"{ map = 'rules', key = {}, value = { verdict = '4294967296' } }",
		"{ map = 'rules', key = {}, value = { verdict = 'VERDICT_DROP\\0' } }",
		"{ map = 'rules', key = {}, value = { verdict = 4294967296 } }",
		"{ map = 'rules', key = {}, value = { verdict = -1 } }",
		"{ map = 'rules', key = {}, value = { level = 2147483648 } }",
		"{ map = 'rules', key = {}, value = { verdict = {} } }",
	};
	const struct attach_map_entry *entry;
	struct attach_plan plan = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(taken); i++) {
		UNIT_CHECK(0, !typed_plan(taken[i], &plan), "%s is no plan", taken[i]);
		attach_plan_free(&plan);
	}
	for (i = 0; i < ARRAY_SIZE(refused); i++) {
		UNIT_CHECK(0, typed_plan(refused[i], &plan) == -EINVAL,
			   "%s is a plan", refused[i]);
		EXPECT_TRUE(!plan.entries);
	}
	entry = typed_entry(taken[0], &plan);
	EXPECT_MEMEQ(entry->key, "\xff\xff\xff\xff", 4);
	EXPECT_MEMEQ(entry->value, "\xff\xff\xff\xff\xff\xff\x1f\0", 8);
	attach_plan_free(&plan);
	entry = typed_entry(taken[1], &plan);
	EXPECT_MEMEQ(entry->value + 16, "\0\0\0\0\0\0\0\x80", 8);
	attach_plan_free(&plan);
	entry = typed_entry(taken[2], &plan);
	EXPECT_MEMEQ(entry->value + 4, "\0\0\0\0", 4);
	EXPECT_MEMEQ(entry->value + 16, "\xff\xff\xff\xff\xff\xff\xff\x7f", 8);
	attach_plan_free(&plan);
	entry = typed_entry(taken[3], &plan);
	EXPECT_MEMEQ(entry->value, "\0\x7f", 2);
	EXPECT_MEMEQ(entry->value + 32, "\0\0\0\x80", 4);
	attach_plan_free(&plan);
	entry = typed_entry(taken[4], &plan);
	EXPECT_MEMEQ(entry->value + 40, "\xff\xff\xff\xff\xff\xff\xff\xff", 8);
	attach_plan_free(&plan);
}

static void a_table_names_members_and_a_list_fits_its_array(void)
{
	static const char *const refused[] = {
		"{ map = 'rules', key = { adr = 1 }, value = {} }",
		"{ map = 'rules', key = { [1] = 1 }, value = {} }",
		"{ map = 'rules', key = { port = 1, [true] = 1 }, value = {} }",
		"{ map = 'rules', key = 5, value = {} }",
		"{ map = 'rules', key = 'abc', value = 5 }",
		"{ map = 'rules', key = {}, value = { hidden = 1 } }",
		"{ map = 'rules', key = {}, value = { ident = { id = 1, name = 'a' } } }",
		"{ map = 'rules', key = {}, value = { ident = 1 } }",
		"{ map = 'rules', key = { addr = '12345' }, value = {} }",
		"{ map = 'rules', key = { addr = { 1, 2, 3, 4, 5 } }, value = {} }",
		"{ map = 'rules', key = { addr = { 1, [3] = 2 } }, value = {} }",
		"{ map = 'rules', key = { addr = { 1, n = 2 } }, value = {} }",
		"{ map = 'rules', key = { addr = 1 }, value = {} }",
		"{ map = 'rules', key = { addr = { 256 } }, value = {} }",
		"{ map = 'rules', key = {}, value = { ports = 'ab' } }",
		"{ map = 'rules', key = {}, value = { label = '123456789' } }",
		"{ map = 'rules', key = {}, value = { peers = { {}, {}, {} } } }",
		"{ map = 'rules', key = {}, value = { peers = { { port = 65536 } } } }",
		"{ map = 'tags', key = { 1, 2, 3, 4, 5, 6, 7, 8, 9 }, value = {} }",
		"{ map = 'tags', key = {}, value = { { 1, 2, 3 } } }",
		"{ map = 'tags', key = {}, value = { 1 } }",
	};
	const struct attach_map_entry *entry;
	struct attach_plan plan = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(refused); i++) {
		UNIT_CHECK(0, typed_plan(refused[i], &plan) == -EINVAL,
			   "%s is a plan", refused[i]);
		EXPECT_TRUE(!plan.entries);
	}
	entry = typed_entry("{ map = 'rules', key = { addr = '\\1\\2\\3\\4' },"
			    "  value = { label = '12345678', ident = { id = 258 } } }",
			    &plan);
	EXPECT_MEMEQ(entry->key, "\1\2\3\4\0\0", 6);
	EXPECT_MEMEQ(entry->value + 48, "12345678", 8);
	EXPECT_MEMEQ(entry->value + 76, "\2\1\0\0\0\0\0\0", 8);
	attach_plan_free(&plan);
}

static void bitfields_pointers_and_floats_are_not_encoded(void)
{
	static const char *const refused[] = {
		"{ map = 'rules', key = {}, value = { narrow = 1 } }",
		"{ map = 'rules', key = {}, value = { ptr = 1 } }",
		"{ map = 'rules', key = {}, value = { ratio = 1 } }",
	};
	struct attach_plan plan = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(refused); i++) {
		UNIT_CHECK(0, typed_plan(refused[i], &plan) == -EINVAL,
			   "%s is a plan", refused[i]);
		EXPECT_TRUE(!plan.entries);
	}
}

static void a_map_without_a_type_takes_bytes_alone(void)
{
	static const char *const refused[] = {
		"{ map = 'sized', key = 1, value = '\\2\\0\\0\\0' }",
		"{ map = 'sized', key = '\\1\\0\\0\\0', value = {} }",
		"{ map = 'absent', key = 1, value = 'v' }",
		"{ map = 'long_named_map_', key = 1, value = 'v' }",
		"{ map = 'long_named_map', key = 1, value = 'v' }",
	};
	const struct attach_map_entry *entry;
	struct attach_plan plan = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(refused); i++) {
		UNIT_CHECK(0, typed_plan(refused[i], &plan) == -EINVAL,
			   "%s is a plan", refused[i]);
		EXPECT_TRUE(!plan.entries);
	}
	entry = typed_entry("{ map = 'sized', key = '\\1\\0\\0\\0', value = 'ab' }", &plan);
	EXPECT_UEQ(entry->key_len, 4);
	EXPECT_UEQ(entry->value_len, 2);
	attach_plan_free(&plan);
	/* A string is the bytes whatever the type, and the map's size is checked later. */
	entry = typed_entry("{ map = 'by_index', key = '12', value = 'VERDICT_DROP' }", &plan);
	EXPECT_UEQ(entry->key_len, 2);
	EXPECT_UEQ(entry->value_len, 12);
	attach_plan_free(&plan);
	entry = typed_entry("{ map = 'long_named_map_', key = 'k', value = 'v' }", &plan);
	EXPECT_UEQ(entry->key_len, 1);
	attach_plan_free(&plan);
}

static void encoded_entries_count_toward_the_bytes_of_a_plan(void)
{
	struct attach_plan plan = {};

	ASSERT_EQ(typed_plan("{ map = 'by_index', key = 2, value = 1 },"
			     "{ map = 'by_index', key = 1, value = 2 },"
			     "{ map = 'rules', key = {}, value = {} }", &plan), 0);
	ASSERT_UEQ(plan.nr_entries, 3);
	EXPECT_UEQ(plan.bytes_len, 4 + 8 + 4 + 8 + 6 + 112);
	EXPECT_STREQ(plan.maps[0].name, "by_index");
	EXPECT_MEMEQ(plan.maps[0].entries[0].key, "\1\0\0\0", 4);
	EXPECT_MEMEQ(plan.maps[0].entries[0].value, "\2\0\0\0\0\0\0\0", 8);
	attach_plan_free(&plan);
	EXPECT_EQ(typed_plan("{ map = 'by_index', key = 1, value = 1 },"
			     "{ map = 'by_index', key = '\\1\\0\\0\\0', value = 2 }",
			     &plan), -EINVAL);
}

static void a_plan_names_the_maps_it_owns(void)
{
	struct attach_plan plan = {};

	ASSERT_EQ(plan_returned("{ links = {}, maps = {"
				"{ map = 'node_addrs', key = '\\1', value = 'a' },"
				"{ map = 'dev_cfg', key = 'k', value = 'v' } },"
				"owned = { 'peer_addrs', 'node_addrs' } }", &plan), 0);
	ASSERT_UEQ(plan.nr_maps, 3);
	EXPECT_STREQ(plan.maps[0].name, "dev_cfg");
	EXPECT_TRUE(!plan.maps[0].owned);
	EXPECT_STREQ(plan.maps[1].name, "node_addrs");
	EXPECT_TRUE(plan.maps[1].owned);
	EXPECT_UEQ(plan.maps[1].nr_entries, 1);
	EXPECT_STREQ(plan.maps[2].name, "peer_addrs");
	EXPECT_TRUE(plan.maps[2].owned);
	EXPECT_UEQ(plan.maps[2].nr_entries, 0);
	EXPECT_TRUE(!attach_map_find(&plan.maps[2], "\1", 1));
	attach_plan_free(&plan);

	ASSERT_EQ(plan_returned("{ links = {}, owned = { 'node_addrs' } }", &plan), 0);
	ASSERT_UEQ(plan.nr_maps, 1);
	EXPECT_TRUE(plan.maps[0].owned);
	EXPECT_UEQ(plan.nr_entries, 0);
	attach_plan_free(&plan);

	ASSERT_EQ(plan_returned("{ links = {}, owned = {} }", &plan), 0);
	EXPECT_UEQ(plan.nr_maps, 0);
	attach_plan_free(&plan);
}

static void a_plan_names_the_files_it_labels(void)
{
	struct attach_plan plan = {};
	struct policy_label label;

	ASSERT_EQ(plan_returned("{ links = {}, labels = {"
				"{ path = '/usr/sbin/php-fpm*', bit = 0x2 },"
				"{ path = '/usr/sbin/nginx', bit = 2 ^ 63 },"
				"{ path = '/usr/sbin/nginx', bit = 1 } } }", &plan), 0);
	ASSERT_UEQ(plan.nr_labels, 3);
	EXPECT_STREQ(plan.labels[0].path, "/usr/sbin/nginx");
	EXPECT_UEQ(plan.labels[0].bit, 1);
	EXPECT_STREQ(plan.labels[1].path, "/usr/sbin/nginx");
	EXPECT_UEQ(plan.labels[1].bit, 1ULL << 63);
	EXPECT_STREQ(plan.labels[2].path, "/usr/sbin/php-fpm*");
	EXPECT_UEQ(plan.labels[2].bit, 2);
	EXPECT_UEQ(attach_plan_label(&plan, 0, &label), 2);
	EXPECT_STREQ(label.path, "/usr/sbin/nginx");
	EXPECT_TRUE(!label.pattern);
	EXPECT_UEQ(label.bits, 1ULL << 63 | 1);
	EXPECT_UEQ(attach_plan_label(&plan, 2, &label), 3);
	EXPECT_STREQ(label.path, "/usr/sbin/php-fpm*");
	EXPECT_STREQ(label.pattern, "php-fpm*");
	EXPECT_UEQ(label.bits, 2);
	attach_plan_free(&plan);

	ASSERT_EQ(plan_returned("{ links = {}, labels = {} }", &plan), 0);
	EXPECT_UEQ(plan.nr_labels, 0);
	attach_plan_free(&plan);
	ASSERT_EQ(plan_returned("{ links = {} }", &plan), 0);
	EXPECT_UEQ(plan.nr_labels, 0);
	attach_plan_free(&plan);
}

static void a_label_names_the_build_its_files_must_have(void)
{
	char bytes[sizeof(struct elf_test_file) + 1];
	struct attach_plan plan = {};
	struct policy_label label;
	int elf, text, root, fifo[2];

	ASSERT_EQ(plan_returned("{ links = {}, labels = {"
				"{ path = '/usr/sbin/nginx', bit = 8,"
				"  build_id = '" ELF_TEST_BUILD_ID_HEX "' },"
				"{ path = '/usr/sbin/nginx', bit = 2, build_id = 'ab' },"
				"{ path = '/usr/sbin/nginx', bit = 4,"
				"  build_id = '" ELF_TEST_BUILD_ID_HEX "' },"
				"{ path = '/usr/sbin/nginx', bit = 1 },"
				"{ path = '/usr/sbin/nginx', bit = 1, build_id = 'ab' },"
				"{ path = '/usr/sbin/a', bit = 1, build_id = string.rep('ab', 64) } } }",
				&plan), 0);
	ASSERT_UEQ(plan.nr_labels, 6);
	EXPECT_STREQ(plan.labels[0].path, "/usr/sbin/a");
	EXPECT_UEQ(plan.labels[0].build_id_len, UPATCH_BUILD_ID_MAX);
	EXPECT_UEQ(plan.labels[1].build_id_len, 0);
	EXPECT_UEQ(plan.labels[2].build_id_len, 1);
	EXPECT_UEQ(plan.labels[2].build_id[0], 0xab);
	EXPECT_UEQ(plan.labels[3].bit, 2);
	ASSERT_UEQ(plan.labels[4].build_id_len, ELF_TEST_BUILD_ID_LEN);
	EXPECT_MEMEQ(plan.labels[4].build_id, elf_test_build_id, ELF_TEST_BUILD_ID_LEN);
	EXPECT_UEQ(plan.labels[5].bit, 8);

	elf = memfd_create("elf", MFD_CLOEXEC);
	ASSERT_TRUE(elf >= 0);
	elf_test_write(elf);
	text = memfd_create("text", MFD_CLOEXEC);
	ASSERT_TRUE(text >= 0);
	ASSERT_EQ(write_complete(text, "#!/bin/sh\n", 10), 0);
	root = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ASSERT_TRUE(root >= 0);
	ASSERT_EQ(pipe2(fifo, O_CLOEXEC | O_NONBLOCK), 0);
	elf_test_write(fifo[1]);

	EXPECT_UEQ(attach_plan_label(&plan, 1, &label), 2);
	EXPECT_UEQ(label.bits, 1);
	EXPECT_TRUE(!label.names);
	EXPECT_UEQ(attach_plan_label(&plan, 2, &label), 4);
	EXPECT_UEQ(label.bits, 3);
	ASSERT_TRUE(label.names);
	EXPECT_TRUE(!label.names(elf, label.arg));
	EXPECT_UEQ(attach_plan_label(&plan, 4, &label), 6);
	EXPECT_STREQ(label.path, "/usr/sbin/nginx");
	EXPECT_UEQ(label.bits, 0xc);
	ASSERT_TRUE(label.names);
	EXPECT_TRUE(label.names(elf, label.arg));
	EXPECT_TRUE(!label.names(text, label.arg));
	EXPECT_TRUE(!label.names(root, label.arg));
	/* A FIFO that holds the bytes of the build is not read. */
	EXPECT_TRUE(!label.names(fifo[0], label.arg));
	EXPECT_EQ(read(fifo[0], bytes, sizeof(bytes)), (ssize_t)sizeof(struct elf_test_file));

	close(fifo[0]);
	close(fifo[1]);
	close(root);
	close(text);
	close(elf);
	attach_plan_free(&plan);
}

static void labels_shirudo_cannot_set_are_refused(void)
{
	static const char *const refused[] = {
		"{ links = {}, labels = 1 }",
		"{ links = {}, labels = { path = '/a', bit = 1 } }",
		"{ links = {}, labels = { 1 } }",
		"{ links = {}, labels = { [2] = { path = '/a', bit = 1 } } }",
		"{ links = {}, labels = { { bit = 1 } } }",
		"{ links = {}, labels = { { path = 7, bit = 1 } } }",
		"{ links = {}, labels = { { path = 'usr/sbin/nginx', bit = 1 } } }",
		"{ links = {}, labels = { { path = '/usr/sbin/', bit = 1 } } }",
		"{ links = {}, labels = { { path = '/usr/*/nginx', bit = 1 } } }",
		"{ links = {}, labels = { { path = '/usr\\0/nginx', bit = 1 } } }",
		"{ links = {}, labels = { { path = '/' .. string.rep('a', 255), bit = 1 } } }",
		"{ links = {}, labels = { { path = '/a' } } }",
		"{ links = {}, labels = { { path = '/a', bit = 0 } } }",
		"{ links = {}, labels = { { path = '/a', bit = 3 } } }",
		"{ links = {}, labels = { { path = '/a', bit = 0.5 } } }",
		"{ links = {}, labels = { { path = '/a', bit = -1 } } }",
		"{ links = {}, labels = { { path = '/a', bit = 2 ^ 64 } } }",
		"{ links = {}, labels = { { path = '/a', bit = 0 / 0 } } }",
		"{ links = {}, labels = { { path = '/a', bit = '1' } } }",
		"{ links = {}, labels = { { path = '/a', bit = 1, id = 'web' } } }",
		"{ links = {}, labels = { { path = '/a', bit = 1 },"
		"                         { path = '/b', bit = 1 },"
		"                         { path = '/a', bit = 1 } } }",
		"{ links = {}, labels = { { path = '/a', bit = 1, build_id = '' } } }",
		"{ links = {}, labels = { { path = '/a', bit = 1, build_id = 'AB' } } }",
		"{ links = {}, labels = { { path = '/a', bit = 1, build_id = 'abc' } } }",
		"{ links = {}, labels = { { path = '/a', bit = 1, build_id = 'ab\\0' } } }",
		"{ links = {}, labels = { { path = '/a', bit = 1, build_id = 0xab } } }",
		"{ links = {}, labels = { { path = '/a', bit = 1, build_id = false } } }",
		"{ links = {}, labels = { { path = '/a', bit = 1,"
		"                           build_id = string.rep('ab', 65) } } }",
		"{ links = {}, labels = { { path = '/a', bit = 1, build_id = 'ab' },"
		"                         { path = '/a', bit = 1 },"
		"                         { path = '/a', bit = 1, build_id = 'ab' } } }",
	};
	struct attach_plan plan = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(refused); i++) {
		UNIT_CHECK(0, plan_returned(refused[i], &plan) == -EINVAL,
			   "%s is a plan", refused[i]);
		EXPECT_TRUE(!plan.labels);
	}
}

static void a_plan_holds_as_many_labels_as_the_cap(void)
{
	static const char many[] =
		"local labels = {} "
		"for i = 1, %d do labels[i] = { path = '/bin/' .. i, bit = 1 } end "
		"return { links = {}, labels = labels }";
	struct attach_plan plan = {};
	char body[256], text[320];

	ASSERT_TRUE(strsprintf(body, sizeof(body), many, (int)ATTACH_LABELS_MAX) > 0);
	ASSERT_TRUE(strsprintf(text, sizeof(text), BODY("%s"), body) > 0);
	ASSERT_EQ(plan_of(text, &plan), 0);
	EXPECT_UEQ(plan.nr_labels, ATTACH_LABELS_MAX);
	attach_plan_free(&plan);

	ASSERT_TRUE(strsprintf(body, sizeof(body), many, (int)ATTACH_LABELS_MAX + 1) > 0);
	ASSERT_TRUE(strsprintf(text, sizeof(text), BODY("%s"), body) > 0);
	EXPECT_EQ(plan_of(text, &plan), -EINVAL);
}

/* The upatch declares the maps a program reads the bits from, or its plan sets none. */
static void a_upatch_without_the_policy_maps_labels_no_file(void)
{
	struct attach_plan plan = {};

	shares_policy = false;
	EXPECT_EQ(plan_returned("{ links = {}, labels = { { path = '/a', bit = 1 } } }",
				&plan), -EINVAL);
	ASSERT_EQ(plan_returned("{ links = {}, labels = {} }", &plan), 0);
	attach_plan_free(&plan);
}

static const struct attach_script reported = {
	.programs = programs,
	.nr_programs = ARRAY_SIZE(programs),
};

/* What a report prints of the plan, in text of size bytes. */
static void report_of(const struct attach_plan *plan, char *text, size_t size)
{
	FILE *out = fmemopen(text, size, "w");

	ASSERT_TRUE(out);
	attach_plan_print(out, &reported, plan);
	ASSERT_EQ(fclose(out), 0);
}

static void a_plan_is_reported_as_links_map_entries_owned_maps_and_labels(void)
{
	struct attach_plan plan = {};
	struct json_emit e = {};
	char text[1024] = "";
	char json[1024];

	ASSERT_EQ(plan_returned("{ links = { { program = 'xdp_main', ifindex = 9, on_refusal = 'skip' }, "
				"{ program = 'xdp_main', ifindex = 7 } }, "
				"maps = { { map = 'peers', key = 'ab', value = '\\1\\2\\255' }, "
				"{ map = 'nodes', key = shirudo.u32le(7), value = '' } }, "
				"owned = { 'peers', 'routes' }, "
				"labels = { { path = '/usr/sbin/php-fpm*', bit = 0x10, build_id = '0a1b' }, "
				"{ path = '/usr/sbin/a-server-with-a-longer-name', bit = 2 ^ 63 } } }",
				&plan), 0);
	report_of(&plan, text, sizeof(text));
	EXPECT_STREQ(text,
		     "\nDevice links (2):\n"
		     "  PROGRAM                   SECTION    IFINDEX     ON REFUSAL\n"
		     "  xdp_main                  xdp.frags  7           fail\n"
		     "  xdp_main                  xdp.frags  9           skip\n"
		     "\nMap entries (2):\n"
		     "  MAP                       KEY       VALUE\n"
		     "  nodes                     07000000  none\n"
		     "  peers                     6162      0102ff\n"
		     "\nOwned maps (2):\n"
		     "  peers\n"
		     "  routes\n"
		     "\nPolicy labels (2):\n"
		     "  PATH                                   BUILD ID  BIT\n"
		     "  /usr/sbin/a-server-with-a-longer-name  none      0x8000000000000000\n"
		     "  /usr/sbin/php-fpm*                     0a1b      0x10\n");

	e.buf = json;
	e.cap = sizeof(json);
	json_obj_open(&e);
	attach_plan_emit(&e, &reported, &plan);
	json_obj_close(&e);
	ASSERT_EQ(e.err, 0);
	EXPECT_STREQ(json,
		     "{\"links\":["
		     "{\"program\":\"xdp_main\",\"section\":\"xdp.frags\",\"ifindex\":7,\"on_refusal\":\"fail\"},"
		     "{\"program\":\"xdp_main\",\"section\":\"xdp.frags\",\"ifindex\":9,\"on_refusal\":\"skip\"}],"
		     "\"uprobe_links\":[],"
		     "\"map_entries\":["
		     "{\"map\":\"nodes\",\"key\":\"07000000\",\"value\":\"\"},"
		     "{\"map\":\"peers\",\"key\":\"6162\",\"value\":\"0102ff\"}],"
		     "\"owned_maps\":[\"peers\",\"routes\"],"
		     "\"policy_labels\":["
		     "{\"path\":\"/usr/sbin/a-server-with-a-longer-name\",\"build_id\":null,"
		     "\"bit\":9223372036854775808},"
		     "{\"path\":\"/usr/sbin/php-fpm*\",\"build_id\":\"0a1b\",\"bit\":16}]}");
	attach_plan_free(&plan);
}

static void a_plan_without_links_or_maps_is_reported_as_none(void)
{
	struct attach_plan plan = {};
	struct json_emit e = {};
	char text[256] = "";
	char json[160];

	ASSERT_EQ(plan_returned("{ links = {} }", &plan), 0);
	report_of(&plan, text, sizeof(text));
	EXPECT_STREQ(text, "\nDevice links (0):\n  none\n"
			   "\nMap entries (0):\n  none\n"
			   "\nOwned maps (0):\n  none\n"
			   "\nPolicy labels (0):\n  none\n");
	e.buf = json;
	e.cap = sizeof(json);
	json_obj_open(&e);
	attach_plan_emit(&e, &reported, &plan);
	json_obj_close(&e);
	ASSERT_EQ(e.err, 0);
	EXPECT_STREQ(json, "{\"links\":[],\"uprobe_links\":[],\"map_entries\":[],"
			   "\"owned_maps\":[],\"policy_labels\":[]}");
	attach_plan_free(&plan);
}

/* A row shows 32 bytes of a key or a value, and the JSON all of them. */
static void a_report_cuts_a_long_key_or_value_and_json_does_not(void)
{
	static const char row[] =
		"  m                         "
		"6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b..  "
		"7676767676767676767676767676767676767676767676767676767676767676\n";
	static const char key[] =
		"\"key\":\"6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b\",";
	struct json_emit e = { .max = 4096 };
	struct attach_plan plan = {};
	char text[512] = "";

	ASSERT_EQ(plan_returned("{ links = {}, maps = { "
				"{ map = 'm', key = string.rep('k', 33), value = string.rep('v', 32) } } }",
				&plan), 0);
	report_of(&plan, text, sizeof(text));
	EXPECT_TRUE(str_contains(text, row));
	json_obj_open(&e);
	attach_plan_emit(&e, &reported, &plan);
	json_obj_close(&e);
	ASSERT_EQ(e.err, 0);
	EXPECT_TRUE(str_contains(e.buf, key));
	xfree(e.buf, e.cap);
	attach_plan_free(&plan);
}

static void owned_maps_shirudo_cannot_name_are_refused(void)
{
	static const char *const refused[] = {
		"{ links = {}, owned = 'node_addrs' }",
		"{ links = {}, owned = { 1 } }",
		"{ links = {}, owned = { {} } }",
		"{ links = {}, owned = { '' } }",
		"{ links = {}, owned = { '.rodata' } }",
		"{ links = {}, owned = { '0123456789abcdef' } }",
		"{ links = {}, owned = { 'm', 'n', 'm' } }",
		"{ links = {}, owned = { m = 'm' } }",
		"{ links = {}, owned = { [2] = 'm' } }",
		"{ links = {}, maps = { { map = 'm', key = 'k', value = 'v', owned = true } } }",
	};
	struct attach_plan plan = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(refused); i++) {
		UNIT_CHECK(0, plan_returned(refused[i], &plan) == -EINVAL,
			   "%s is a plan", refused[i]);
		EXPECT_TRUE(!plan.maps);
	}
	ASSERT_EQ(plan_of(BODY("local maps, owned = {}, {} "
			       "for i = 1, 32 do "
			       "maps[i] = { map = 'm' .. i, key = 'k', value = 'v' } "
			       "owned[i] = 'o' .. i end "
			       "return { links = {}, maps = maps, owned = owned }"), &plan), 0);
	EXPECT_UEQ(plan.nr_maps, ATTACH_MAPS_MAX);
	attach_plan_free(&plan);
	EXPECT_EQ(plan_of(BODY("local maps, owned = {}, {} "
			       "for i = 1, 32 do "
			       "maps[i] = { map = 'm' .. i, key = 'k', value = 'v' } "
			       "owned[i] = 'o' .. i end "
			       "owned[33] = 'last' "
			       "return { links = {}, maps = maps, owned = owned }"), &plan),
		  -EINVAL);
}

static void a_plan_holds_as_many_map_entries_and_maps_as_the_caps(void)
{
	struct attach_plan plan = {};

	ASSERT_EQ(plan_of(BODY("local maps = {} "
			       "for i = 1, 65536 do "
			       "maps[i] = { map = 'm' .. i % 64, key = shirudo.u32le(65536 - i), value = 'v' } end "
			       "return { links = {}, maps = maps }"), &plan), 0);
	ASSERT_UEQ(plan.nr_entries, ATTACH_MAP_ENTRIES_MAX);
	ASSERT_UEQ(plan.nr_maps, ATTACH_MAPS_MAX);
	EXPECT_STREQ(plan.maps[0].name, "m0");
	EXPECT_UEQ(plan.maps[0].nr_entries, ATTACH_MAP_ENTRIES_MAX / ATTACH_MAPS_MAX);
	EXPECT_STREQ(plan.maps[ATTACH_MAPS_MAX - 1].name, "m9");
	attach_plan_free(&plan);

	EXPECT_EQ(plan_of(BODY("local maps = {} "
			       "for i = 1, 65537 do "
			       "maps[i] = { map = 'm', key = shirudo.u32le(i), value = 'v' } end "
			       "return { links = {}, maps = maps }"), &plan), -EINVAL);
	EXPECT_EQ(plan_of(BODY("local maps = {} "
			       "for i = 1, 65 do "
			       "maps[i] = { map = 'm' .. i, key = 'k', value = 'v' } end "
			       "return { links = {}, maps = maps }"), &plan), -EINVAL);
}

static void the_keys_and_values_of_a_plan_are_four_megabytes(void)
{
	struct attach_plan plan = {};

	ASSERT_EQ(plan_of(BODY("local big = string.rep('v', 1048575) "
			       "local maps = {} "
			       "for i = 1, 4 do "
			       "maps[i] = { map = 'm', key = string.char(i), value = big } end "
			       "return { links = {}, maps = maps }"), &plan), 0);
	EXPECT_UEQ(plan.bytes_len, ATTACH_MAP_BYTES_MAX);
	EXPECT_UEQ(plan.maps[0].entries[3].value_len, 1048575);
	attach_plan_free(&plan);

	EXPECT_EQ(plan_of(BODY("local big = string.rep('v', 1048575) "
			       "local maps = {} "
			       "for i = 1, 4 do "
			       "maps[i] = { map = 'm', key = string.char(i), value = big } end "
			       "maps[5] = { map = 'm', key = 'kk', value = '' } "
			       "return { links = {}, maps = maps }"), &plan), -EINVAL);
}

static void a_name_two_programs_share_names_neither(void)
{
	static const struct attach_program twins[] = {
		{ .name = "xdp_main", .section = "xdp.frags", .site = ATTACH_SITE_DEVICE },
		{ .name = "xdp_main", .section = "xdp.frags", .site = ATTACH_SITE_DEVICE },
	};
	static const char text[] = BODY("return " ONE_LINK);
	struct attach_source source = {
		.name = "unit.lua", .text = text, .len = sizeof(text) - 1,
	};
	struct attach_script script = {
		.sources = &source,
		.nr_sources = 1,
		.entrypoint = "attach",
		.programs = twins,
		.nr_programs = ARRAY_SIZE(twins),
	};
	struct attach_plan plan = {};

	EXPECT_EQ(attach_script_plan(-1, &script, NULL, ATTACH_REASON_LOAD, &plan), -EINVAL);
}

static void a_plan_holds_as_many_links_as_the_cap(void)
{
	struct attach_plan plan = {};

	ASSERT_EQ(plan_of(BODY("local links = {} "
			       "for i = 1, 65536 do "
			       "links[i] = { program = 'xdp_main', ifindex = 65537 - i } end "
			       "return { links = links }"), &plan), 0);
	ASSERT_UEQ(plan.nr_links, ATTACH_LINKS_MAX);
	EXPECT_UEQ(plan.links[0].ifindex, 1);
	EXPECT_UEQ(plan.links[ATTACH_LINKS_MAX - 1].ifindex, ATTACH_LINKS_MAX);
	attach_plan_free(&plan);

	EXPECT_EQ(plan_of(BODY("local links = {} "
			       "for i = 1, 65537 do "
			       "links[i] = { program = 'xdp_main', ifindex = i } end "
			       "return { links = links }"), &plan), -EINVAL);
}

struct link_answer {
	struct ifinfomsg	info;
	struct nlattr		name_attr;
	char			name[8];
};

/* Programs of which two go into files, as a bare uprobe section does. */
static const struct attach_program placed[] = {
	{ .name = "xdp_main", .section = "xdp.frags", .site = ATTACH_SITE_DEVICE },
	{ .name = "on_call", .section = "uprobe", .site = ATTACH_SITE_FILE },
	{ .name = "on_return", .section = "uretprobe.s", .site = ATTACH_SITE_FILE },
	{ .name = "on_exec", .section = "kprobe" },
};

static int placed_plan_of(const char *text, struct attach_plan *plan)
{
	struct attach_source source = {
		.name = "unit.lua", .text = text, .len = strlen(text),
	};
	struct attach_script script = {
		.sources = &source,
		.nr_sources = 1,
		.entrypoint = "attach",
		.programs = placed,
		.nr_programs = ARRAY_SIZE(placed),
	};

	return attach_script_plan(-1, &script, NULL, ATTACH_REASON_LOAD, plan);
}

static int probes_returned(const char *links, struct attach_plan *plan)
{
	char text[2048];

	if (strsprintf(text, sizeof(text), BODY("return { links = { %s } }"), links) < 0)
		return -E2BIG;
	return placed_plan_of(text, plan);
}

#define LIBSSL	"file = '/usr/lib/libssl.so.3', build_id = '9512711d'"

static void a_link_puts_a_program_into_a_file(void)
{
	struct attach_plan plan = {};

	ASSERT_EQ(probes_returned("{ program = 'on_return', " LIBSSL ", offset = 0x35920, "
				  "cookie = 0x78008b, expect = '\\243\\15\\0', on_refusal = 'skip' }, "
				  "{ program = 'xdp_main', ifindex = 4 }, "
				  "{ program = 'on_call', " LIBSSL ", offset = 2 ^ 32 - 1 }",
				  &plan), 0);
	ASSERT_UEQ(plan.nr_links, 1);
	EXPECT_UEQ(plan.links[0].program, 0);
	EXPECT_UEQ(plan.links[0].ifindex, 4);
	ASSERT_UEQ(plan.nr_probes, 2);
	EXPECT_UEQ(plan.probes[0].program, 1);
	EXPECT_STREQ(plan.probes[0].file, "/usr/lib/libssl.so.3");
	ASSERT_UEQ(plan.probes[0].build_id_len, 4);
	EXPECT_MEMEQ(plan.probes[0].build_id, "\x95\x12\x71\x1d", 4);
	EXPECT_UEQ(plan.probes[0].offset, UINT32_MAX);
	EXPECT_UEQ(plan.probes[0].cookie, 0);
	EXPECT_UEQ(plan.probes[0].expect_len, 0);
	EXPECT_FALSE(plan.probes[0].skip_refused);
	EXPECT_UEQ(plan.probes[1].program, 2);
	EXPECT_UEQ(plan.probes[1].offset, 0x35920);
	EXPECT_UEQ(plan.probes[1].cookie, 0x78008b);
	ASSERT_UEQ(plan.probes[1].expect_len, 3);
	EXPECT_MEMEQ(plan.probes[1].expect, "\xf3\x0f\x00", 3);
	EXPECT_TRUE(plan.probes[1].skip_refused);
	attach_plan_free(&plan);
}

static void a_link_into_a_file_takes_the_longest_of_each_field(void)
{
	struct attach_plan plan = {};

	ASSERT_EQ(placed_plan_of(BODY("return { links = { { program = 'on_call', "
				      "file = '/' .. string.rep('f', 4094), "
				      "build_id = string.rep('0a', 64), offset = 0, cookie = 2 ^ 53, "
				      "expect = string.rep('e', 32) } } }"), &plan), 0);
	ASSERT_UEQ(plan.nr_probes, 1);
	EXPECT_UEQ(strlen(plan.probes[0].file), ATTACH_PROBE_FILE_SIZE - 1);
	EXPECT_UEQ(plan.probes[0].build_id_len, UPATCH_BUILD_ID_MAX);
	EXPECT_UEQ(plan.probes[0].build_id[UPATCH_BUILD_ID_MAX - 1], 0x0a);
	EXPECT_UEQ(plan.probes[0].cookie, ATTACH_PROBE_COOKIE_MAX);
	EXPECT_UEQ(plan.probes[0].expect_len, ATTACH_PROBE_EXPECT_MAX);
	attach_plan_free(&plan);
}

#define IN_FILE(fields)	"{ program = 'on_call', " fields " }"

static void a_link_into_a_file_shirudo_cannot_make_is_refused(void)
{
	static const char *const refused[] = {
		IN_FILE("build_id = 'ab', offset = 0"),
		IN_FILE("file = 7, build_id = 'ab', offset = 0"),
		IN_FILE("file = '', build_id = 'ab', offset = 0"),
		IN_FILE("file = 'lib/libssl.so.3', build_id = 'ab', offset = 0"),
		IN_FILE("file = '/lib\\0/libssl.so.3', build_id = 'ab', offset = 0"),
		IN_FILE("file = '/' .. string.rep('f', 4095), build_id = 'ab', offset = 0"),
		IN_FILE("file = '/lib/x', offset = 0"),
		IN_FILE("file = '/lib/x', build_id = 7, offset = 0"),
		IN_FILE("file = '/lib/x', build_id = '', offset = 0"),
		IN_FILE("file = '/lib/x', build_id = 'AB', offset = 0"),
		IN_FILE("file = '/lib/x', build_id = 'abc', offset = 0"),
		IN_FILE("file = '/lib/x', build_id = 'zz', offset = 0"),
		IN_FILE("file = '/lib/x', build_id = 'ab\\0', offset = 0"),
		IN_FILE("file = '/lib/x', build_id = string.rep('ab', 65), offset = 0"),
		IN_FILE("file = '/lib/x', build_id = 'ab'"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = -1"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = 1.5"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = '8'"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = 2 ^ 32"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = 0 / 0"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = 0, cookie = -1"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = 0, cookie = 1.5"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = 0, cookie = '1'"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = 0, cookie = 2 ^ 53 + 2"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = 0, expect = ''"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = 0, expect = 7"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = 0, "
			"expect = string.rep('e', 33)"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = 0, on_refusal = 'drop'"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = 0, ifindex = 3"),
		IN_FILE("file = '/lib/x', build_id = 'ab', offset = 0, [1] = 2"),
		"{ program = 'xdp_main', file = '/lib/x', build_id = 'ab', offset = 0 }",
		"{ program = 'xdp_main', ifindex = 3, cookie = 1 }",
		"{ program = 'on_exec', file = '/lib/x', build_id = 'ab', offset = 0 }",
	};
	struct attach_plan plan = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(refused); i++) {
		UNIT_CHECK(0, probes_returned(refused[i], &plan) == -EINVAL,
			   "%s is a link", refused[i]);
		EXPECT_TRUE(!plan.probes && !plan.links);
	}
}

/* By program, file, build ID, offset and cookie: what makes a link the one it is. */
static void the_links_into_files_come_in_one_order(void)
{
	static const struct {
		__u32 program;
		const char *file;
		__u8 id_len;
		__u8 id;
		__u32 offset;
		__u64 cookie;
	} sorted[] = {
		{ 1, "/lib/a", 1, 0xbb, 9, 0 },
		{ 1, "/lib/b", 1, 0xff, 9, 0 },
		{ 1, "/lib/b", 2, 0xaa, 4, 7 },
		{ 1, "/lib/b", 2, 0xaa, 9, 3 },
		{ 1, "/lib/b", 2, 0xaa, 9, 5 },
		{ 1, "/lib/b", 2, 0xab, 1, 0 },
		{ 2, "/lib/a", 1, 0xbb, 9, 0 },
	};
	static const char links[] =
		"{ program = 'on_return', file = '/lib/a', build_id = 'bb', offset = 9 }, "
		"{ program = 'on_call', file = '/lib/b', build_id = 'ab00', offset = 1 }, "
		"{ program = 'on_call', file = '/lib/b', build_id = 'aa00', offset = 9, cookie = 5 }, "
		"{ program = 'on_call', file = '/lib/b', build_id = 'aa00', offset = 9, cookie = 3 }, "
		"{ program = 'on_call', file = '/lib/b', build_id = 'aa00', offset = 4, cookie = 7 }, "
		"{ program = 'on_call', file = '/lib/b', build_id = 'ff', offset = 9 }, "
		"{ program = 'on_call', file = '/lib/a', build_id = 'bb', offset = 9 }";
	struct attach_plan plan = {};
	size_t i;

	ASSERT_EQ(probes_returned(links, &plan), 0);
	ASSERT_UEQ(plan.nr_probes, ARRAY_SIZE(sorted));
	for (i = 0; i < ARRAY_SIZE(sorted); i++) {
		const struct attach_probe *probe = &plan.probes[i];

		UNIT_CHECK(0, probe->program == sorted[i].program &&
			   !strcmp(probe->file, sorted[i].file) &&
			   probe->build_id_len == sorted[i].id_len &&
			   probe->build_id[0] == sorted[i].id &&
			   probe->offset == sorted[i].offset && probe->cookie == sorted[i].cookie,
			   "link %zu is %s at %u with the cookie %llu", i, probe->file,
			   probe->offset, probe->cookie);
		if (i)
			EXPECT_TRUE(attach_probe_compare(probe - 1, probe) < 0);
		EXPECT_EQ(attach_probe_compare(probe, probe), 0);
	}
	attach_plan_free(&plan);
}

static void a_plan_names_a_link_into_a_file_once(void)
{
	struct attach_plan plan = {};

	EXPECT_EQ(probes_returned(IN_FILE(LIBSSL ", offset = 8") ", "
				  IN_FILE(LIBSSL ", offset = 4") ", "
				  IN_FILE(LIBSSL ", offset = 8, on_refusal = 'skip', expect = 'e'"),
				  &plan), -EINVAL);
	EXPECT_TRUE(!plan.probes);
	ASSERT_EQ(probes_returned(IN_FILE(LIBSSL ", offset = 8") ", "
				  IN_FILE(LIBSSL ", offset = 8, cookie = 1") ", "
				  "{ program = 'on_return', " LIBSSL ", offset = 8 }", &plan), 0);
	EXPECT_UEQ(plan.nr_probes, 3);
	attach_plan_free(&plan);
}

static void a_plan_holds_as_many_links_into_files_as_the_cap(void)
{
	struct attach_plan plan = {}, over = {};

	ASSERT_EQ(placed_plan_of(BODY("local links = {} "
				      "for i = 1, 1024 do "
				      "links[i] = " IN_FILE(LIBSSL ", offset = 1024 - i") " end "
				      "links[1025] = { program = 'xdp_main', ifindex = 1 } "
				      "return { links = links }"), &plan), 0);
	ASSERT_UEQ(plan.nr_probes, ATTACH_PROBES_MAX);
	EXPECT_UEQ(plan.probes[0].offset, 0);
	EXPECT_UEQ(plan.probes[ATTACH_PROBES_MAX - 1].offset, ATTACH_PROBES_MAX - 1);
	EXPECT_UEQ(plan.nr_links, 1);
	attach_plan_free(&plan);

	EXPECT_EQ(placed_plan_of(BODY("local links = {} "
				      "for i = 1, 1025 do "
				      "links[i] = " IN_FILE(LIBSSL ", offset = i") " end "
				      "return { links = links }"), &over), -EINVAL);
	EXPECT_TRUE(!over.probes);
}

static const struct attach_script placing = {
	.programs = placed,
	.nr_programs = ARRAY_SIZE(placed),
};

/* The section shows only for a script with a program that goes into files. */
static void a_report_lists_the_links_into_files_in_a_section_of_their_own(void)
{
	static const char want_text[] =
		"\nDevice links (0):\n  none\n"
		"\nUprobe links (2):\n"
		"  PROGRAM                   SECTION      OFFSET      COOKIE              ON REFUSAL  BUILD ID  FILE\n"
		"  on_call                   uprobe       0x35920     0x78008b            skip        9512711d  /usr/lib/libssl.so.3\n"
		"  on_return                 uretprobe.s  0xbaa40     0x0                 fail        9512711d  /usr/lib/libssl.so.3\n"
		"\nMap entries (0):\n";
	static const char want_json[] =
		"{\"links\":[],\"uprobe_links\":["
		"{\"program\":\"on_call\",\"section\":\"uprobe\","
		"\"file\":\"/usr/lib/libssl.so.3\",\"build_id\":\"9512711d\","
		"\"offset\":219424,\"cookie\":7864459,\"expect\":null,"
		"\"on_refusal\":\"skip\"},"
		"{\"program\":\"on_return\",\"section\":\"uretprobe.s\","
		"\"file\":\"/usr/lib/libssl.so.3\",\"build_id\":\"9512711d\","
		"\"offset\":764480,\"cookie\":0,\"expect\":\"f30f\","
		"\"on_refusal\":\"fail\"}],\"map_entries\":[]";
	struct attach_plan plan = {};
	struct json_emit e = {};
	char text[1024] = "";
	char json[1024];
	FILE *out;

	ASSERT_EQ(probes_returned("{ program = 'on_return', " LIBSSL ", offset = 0xbaa40, "
				  "expect = '\\243\\15' }, "
				  "{ program = 'on_call', " LIBSSL ", offset = 0x35920, "
				  "cookie = 0x78008b, on_refusal = 'skip' }", &plan), 0);
	out = fmemopen(text, sizeof(text), "w");
	ASSERT_TRUE(out);
	attach_plan_print(out, &placing, &plan);
	ASSERT_EQ(fclose(out), 0);
	EXPECT_TRUE(str_after_prefix(text, want_text));

	e.buf = json;
	e.cap = sizeof(json);
	json_obj_open(&e);
	attach_plan_emit(&e, &placing, &plan);
	json_obj_close(&e);
	ASSERT_EQ(e.err, 0);
	EXPECT_TRUE(str_after_prefix(json, want_json));
	attach_plan_free(&plan);

	ASSERT_EQ(probes_returned("{ program = 'xdp_main', ifindex = 4 }", &plan), 0);
	out = fmemopen(text, sizeof(text), "w");
	ASSERT_TRUE(out);
	attach_plan_print(out, &placing, &plan);
	ASSERT_EQ(fclose(out), 0);
	EXPECT_TRUE(str_contains(text, "\nUprobe links (0):\n  none\n"));
	attach_plan_free(&plan);
}

static void fake_link(int ifindex, const char *name)
{
	struct link_answer answer = {
		.info.ifi_index = ifindex,
		.name_attr = { NLA_HDRLEN + sizeof(answer.name), IFLA_IFNAME },
	};

	memcpy(answer.name, name, strlen(name));
	fake_message(RTM_NEWLINK, NLM_F_MULTI, &answer, sizeof(answer));
}

#define EVERY_DEVICE							\
	BODY("local links = {} "					\
	     "for i, msg in ipairs(shirudo.nl_dump(0, 18, 'ask')) do "	\
	     "links[i] = { program = 'xdp_main', ifindex = msg:u32(4) } end " \
	     "return { links = links }")

static void a_dump_hands_the_script_each_answer(void)
{
	struct attach_plan plan = {};
	struct nlmsghdr sent;

	fake_link(4, "eth0");
	fake_link(2, "bond0");
	fake_done(0);
	ASSERT_EQ(plan_of(EVERY_DEVICE, &plan), 0);
	ASSERT_UEQ(plan.nr_links, 2);
	EXPECT_UEQ(plan.links[0].ifindex, 2);
	EXPECT_UEQ(plan.links[1].ifindex, 4);
	attach_plan_free(&plan);

	EXPECT_EQ(fake_kernel.protocol, NETLINK_ROUTE);
	ASSERT_UEQ(fake_kernel.request_len, NLMSG_LENGTH(3));
	memcpy(&sent, fake_kernel.request, sizeof(sent));
	EXPECT_UEQ(sent.nlmsg_type, RTM_GETLINK);
	EXPECT_UEQ(sent.nlmsg_flags, NLM_F_REQUEST | NLM_F_DUMP);
	EXPECT_MEMEQ(fake_kernel.request + NLMSG_HDRLEN, "ask", 3);
}

/* The script of text, run for its plan with its dumps recorded or replayed. */
static int plan_with(const char *text, struct attach_recorder *recorder,
		     struct attach_recording *recording, struct attach_plan *plan)
{
	struct attach_source source = {
		.name = "unit.lua", .text = text, .len = strlen(text),
	};
	struct attach_script script = {
		.sources = &source,
		.nr_sources = 1,
		.entrypoint = "attach",
		.programs = programs,
		.nr_programs = ARRAY_SIZE(programs),
	};

	if (recorder)
		return attach_script_record(&script, NULL, ATTACH_REASON_LOAD,
					    recorder, plan);
	return attach_script_replay(&script, NULL, ATTACH_REASON_LOAD, recording,
				    plan);
}

static void a_run_replays_the_dumps_another_recorded(void)
{
	struct attach_recorder recorder = {};
	struct attach_recording recording;
	struct attach_plan plan = {};
	const __u8 *bytes;
	__u32 sockets;
	size_t len;

	fake_link(4, "eth0");
	fake_link(2, "bond0");
	fake_done(0);
	ASSERT_EQ(plan_with(EVERY_DEVICE, &recorder, NULL, &plan), 0);
	ASSERT_UEQ(plan.nr_links, 2);
	attach_plan_free(&plan);
	ASSERT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), 0);
	ASSERT_EQ(attach_recording_parse(bytes, len, &recording), 0);
	ASSERT_UEQ(recording.nr_dumps, 1);
	EXPECT_UEQ(recording.dumps[0].protocol, NETLINK_ROUTE);
	EXPECT_UEQ(recording.dumps[0].type, RTM_GETLINK);
	EXPECT_MEMEQ(recording.dumps[0].request, "ask", 3);
	EXPECT_UEQ(recording.dumps[0].nr_answers, 2);

	sockets = fake_kernel.sockets;
	ASSERT_EQ(plan_with(EVERY_DEVICE, NULL, &recording, &plan), 0);
	ASSERT_UEQ(plan.nr_links, 2);
	EXPECT_UEQ(plan.links[0].ifindex, 2);
	EXPECT_UEQ(plan.links[1].ifindex, 4);
	attach_plan_free(&plan);
	/* A second run starts the recording over, and a dump asked twice gets it twice. */
	ASSERT_EQ(plan_with(BODY("local first = shirudo.nl_dump(0, 18, 'ask') "
				 "local again = shirudo.nl_dump(0, 18, 'ask') "
				 "assert(#first == 2 and #again == 2) "
				 "assert(again[2]:u32(4) == 2) "
				 "return { links = {} }"), NULL, &recording, &plan), 0);
	attach_plan_free(&plan);
	EXPECT_UEQ(fake_kernel.sockets, sockets);
	attach_recorder_free(&recorder);
}

static void a_replay_fails_on_a_dump_its_recording_lacks(void)
{
	static const char *const lacking[] = {
		BODY("shirudo.nl_dump(0, 18, 'asks') return { links = {} }"),
		BODY("shirudo.nl_dump(0, 22, 'ask') return { links = {} }"),
		BODY("shirudo.nl_dump(16, 18, 'ask') return { links = {} }"),
	};
	struct attach_recorder recorder = {};
	struct attach_recording recording;
	struct attach_plan plan = {};
	const __u8 *bytes;
	__u32 sockets;
	size_t len, i;

	fake_link(4, "eth0");
	fake_done(0);
	ASSERT_EQ(plan_with(EVERY_DEVICE, &recorder, NULL, &plan), 0);
	attach_plan_free(&plan);
	ASSERT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), 0);
	ASSERT_EQ(attach_recording_parse(bytes, len, &recording), 0);
	sockets = fake_kernel.sockets;
	for (i = 0; i < ARRAY_SIZE(lacking); i++) {
		UNIT_CHECK(0, plan_with(lacking[i], NULL, &recording, &plan) == -EINVAL,
			   "%s has a plan", lacking[i]);
		EXPECT_TRUE(!plan.links);
	}
	EXPECT_UEQ(fake_kernel.sockets, sockets);
	attach_recorder_free(&recorder);
}

static void a_recorder_keeps_the_dumps_of_a_run_that_fails(void)
{
	struct attach_recorder recorder = {};
	struct attach_recording recording;
	struct attach_plan plan = {};
	const __u8 *bytes;
	size_t len;

	fake_link(4, "eth0");
	fake_done(0);
	EXPECT_EQ(plan_with(BODY("shirudo.nl_dump(0, 18, '') error('no rule')"),
			    &recorder, NULL, &plan), -EINVAL);
	ASSERT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), 0);
	ASSERT_EQ(attach_recording_parse(bytes, len, &recording), 0);
	EXPECT_UEQ(recording.nr_dumps, 1);
	EXPECT_UEQ(recording.dumps[0].nr_answers, 1);
	attach_recorder_free(&recorder);

	/* A dump the kernel refuses is none of the recording. */
	fake_done(-EPERM);
	EXPECT_EQ(plan_with(EVERY_DEVICE, &recorder, NULL, &plan), -EINVAL);
	ASSERT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), 0);
	ASSERT_EQ(attach_recording_parse(bytes, len, &recording), 0);
	EXPECT_UEQ(recording.nr_dumps, 0);
	attach_recorder_free(&recorder);
}

static void the_answers_of_a_recording_pay_for_the_work_of_reading_them(void)
{
	struct attach_recorder recorder = {};
	struct attach_recording recording;
	struct attach_plan plan = {};
	__u8 answers[2000 * 8] = {};
	const __u8 *bytes;
	size_t len;
	__u32 i;

	for (i = 0; i < 2000; i++)
		answers[i * 8] = 4;
	attach_recorder_dump(&recorder, 0, 18, "", 0, answers, sizeof(answers), 2000);
	ASSERT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), 0);
	ASSERT_EQ(attach_recording_parse(bytes, len, &recording), 0);
	ASSERT_EQ(plan_with(BODY("local n = 0 "
				 "for _, msg in ipairs(shirudo.nl_dump(0, 18, '')) do "
				 "for i = 1, 200 do n = n + msg:len() end end"
				 " assert(n == 2000 * 200 * 4) "
				 "return { links = {} }"), NULL, &recording, &plan), 0);
	attach_plan_free(&plan);
	/* The same work without the answers is more than a run pays for. */
	EXPECT_EQ(plan_with(BODY("local n, word = 0, 'four' "
				 "for answer = 1, 2000 do "
				 "for i = 1, 200 do n = n + word:len() end end"
				 " return { links = {} }"), NULL, &recording, &plan),
		  -EINVAL);
	attach_recorder_free(&recorder);
}

static void an_answer_is_read_by_offset_and_by_attribute(void)
{
	struct attach_plan plan = {};

	fake_link(4, "eth0");
	fake_done(0);
	EXPECT_EQ(plan_of(BODY("local msg = shirudo.nl_dump(0, 18, '')[1] "
			       "local name = msg:attr(3, 16) "
			       "assert(msg:len() == 28 and name:len() == 8) "
			       "assert(name:cstring(0, name:len()) == 'eth0') "
			       "assert(msg:attr(3) == nil and msg:attr(4, 16) == nil) "
			       "assert(msg:attr(3, 28) == nil and msg:attr(3, 29) == nil) "
			       "assert(msg:attr(16383, 16) == nil) "
			       "assert(not pcall(msg.attr, msg, 16384)) "
			       "assert(not pcall(msg.attr, msg, 3, -1)) "
			       "assert(not pcall(msg.attr, msg, 3.5)) "
			       "return { links = {} }"), &plan), 0);
	attach_plan_free(&plan);
}

static int plan_after(const char *statement, struct attach_plan *plan)
{
	char text[1024];

	if (strsprintf(text, sizeof(text), BODY("%s return " ONE_LINK),
		       statement) < 0)
		return -E2BIG;
	return plan_of(text, plan);
}

static void a_request_is_only_ever_a_read(void)
{
	static const char *const refused[] = {
		"shirudo.nl_dump(4, 18, '')",
		"shirudo.nl_dump(-1, 18, '')",
		"shirudo.nl_dump(0, 16, '')",
		"shirudo.nl_dump(0, 17, '')",
		"shirudo.nl_dump(0, 19, '')",
		"shirudo.nl_dump(0, 3, '')",
		"shirudo.nl_dump(16, 15, '')",
		"shirudo.nl_dump(0, 65538, '')",
		"shirudo.nl_dump(0, 18.5, '')",
		"shirudo.nl_dump(0, 18, string.rep('x', 513))",
		"shirudo.nl_dump(0, 18)",
	};
	struct attach_plan plan = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(refused); i++)
		UNIT_CHECK(0, plan_after(refused[i], &plan) == -EINVAL,
			   "%s was sent", refused[i]);
	EXPECT_UEQ(fake_kernel.sockets, 0);

	fake_done(0);
	fake_done(0);
	EXPECT_EQ(plan_after("shirudo.nl_dump(16, 16, string.rep('x', 512)) "
			     "shirudo.nl_dump(0, 30, '')", &plan), 0);
	EXPECT_UEQ(fake_kernel.sockets, 2);
	attach_plan_free(&plan);
}

static void a_dump_that_fails_is_an_error_of_the_script(void)
{
	struct nlmsgerr denied = { .error = -EPERM };
	struct attach_plan plan = {};

	EXPECT_EQ(plan_after("shirudo.nl_dump(0, 18, '')", &plan), -EINVAL);
	fake_message(NLMSG_ERROR, 0, &denied, sizeof(denied));
	EXPECT_EQ(plan_after("shirudo.nl_dump(0, 18, '')", &plan), -EINVAL);
	fake_message(NLMSG_ERROR, 0, &denied, sizeof(denied));
	EXPECT_EQ(plan_after("assert(not pcall(shirudo.nl_dump, 0, 18, ''))",
			     &plan), 0);
	attach_plan_free(&plan);
}

static void a_run_makes_sixteen_dumps(void)
{
	struct attach_plan plan = {};
	int i;

	for (i = 0; i < 17; i++)
		fake_done(0);
	EXPECT_EQ(plan_after("for i = 1, 16 do shirudo.nl_dump(0, 18, '') end "
			     "assert(not pcall(shirudo.nl_dump, 0, 18, ''))",
			     &plan), 0);
	EXPECT_UEQ(fake_kernel.sockets, 16);
	attach_plan_free(&plan);
}

/* The directory a case entered, where a script finds the files the case made. */
static const char *files_dir(void)
{
	static char dir[PATH_MAX];

	ASSERT_TRUE(getcwd(dir, sizeof(dir)));
	return dir;
}

static void file_of(const char *name, const char *text)
{
	int fd = open(name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);

	ASSERT_TRUE(fd >= 0);
	if (text)
		ASSERT_EQ(write_complete(fd, text, strlen(text)), 0);
	else
		elf_test_write(fd);
	close(fd);
}

/* The plan of a script whose statement reads the case's directory as the local dir. */
static int plan_in_dir(const char *statement, struct attach_recorder *recorder,
		       struct attach_recording *recording, struct attach_plan *plan)
{
	char text[4096];

	if (strsprintf(text, sizeof(text), BODY("local dir = '%s' %s return " ONE_LINK),
		       files_dir(), statement) < 0)
		return -E2BIG;
	if (recorder || recording)
		return plan_with(text, recorder, recording, plan);
	return plan_of(text, plan);
}

/* shirudo.build_id() opens a file through a procfs of its own, which root alone may mount. */
static void need_root(void)
{
	if (geteuid())
		unit_skip("needs root to mount a procfs");
}

static void a_script_reads_the_build_id_of_a_file(void)
{
	struct attach_plan plan = {};
	struct unit_tmpdir tmp;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-attach");
	file_of("libssl.so.3.5", NULL);
	file_of("notes.txt", "no ELF file\n");
	file_of("empty", "");
	ASSERT_EQ(symlink("libssl.so.3.5", "libssl.so.3"), 0);
	EXPECT_EQ(plan_in_dir("assert(shirudo.build_id(dir .. '/libssl.so.3.5') == '"
			      ELF_TEST_BUILD_ID_HEX "') "
			      "assert(shirudo.build_id(dir .. '/libssl.so.3') == '"
			      ELF_TEST_BUILD_ID_HEX "')", NULL, NULL, &plan), 0);
	attach_plan_free(&plan);
	EXPECT_EQ(plan_in_dir("assert(shirudo.build_id(dir .. '/notes.txt') == nil) "
			      "assert(shirudo.build_id(dir .. '/empty') == nil) "
			      "assert(type(shirudo.build_id(dir .. '/absent')) == 'nil') "
			      "assert(shirudo.build_id(dir .. '/notes.txt/below') == nil)",
			      NULL, NULL, &plan), 0);
	attach_plan_free(&plan);
	unlink("libssl.so.3");
	unlink("libssl.so.3.5");
	unlink("notes.txt");
	unlink("empty");
	unit_tmpdir_leave(&tmp);
}

static void a_build_id_is_read_in_the_root_a_run_is_given(void)
{
	struct attach_plan plan = {};
	struct unit_tmpdir tmp;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-attach");
	file_of("libssl.so.3.5", NULL);
	/* An absolute link, which a process with that root follows inside it. */
	ASSERT_EQ(symlink("/libssl.so.3.5", "libssl.so.3"), 0);
	files_root = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ASSERT_TRUE(files_root >= 0);
	EXPECT_EQ(plan_of(BODY("assert(shirudo.build_id('/libssl.so.3') == '"
			       ELF_TEST_BUILD_ID_HEX "') "
			       "assert(shirudo.build_id('/absent') == nil) "
			       "return " ONE_LINK), &plan), 0);
	attach_plan_free(&plan);
	close(files_root);
	unlink("libssl.so.3");
	unlink("libssl.so.3.5");
	unit_tmpdir_leave(&tmp);
}

static void a_build_id_is_of_a_regular_file_at_an_absolute_path(void)
{
	static const char *const refused[] = {
		"shirudo.build_id(dir .. '/directory')",
		"shirudo.build_id(dir .. '/fifo')",
		"shirudo.build_id('/dev/null')",
		"shirudo.build_id('library')",
		"shirudo.build_id('')",
		"shirudo.build_id('./library')",
		"shirudo.build_id(dir .. '/library\\0')",
		"shirudo.build_id('/' .. string.rep('a', 4095))",
		"shirudo.build_id()",
		"shirudo.build_id({})",
	};
	struct attach_plan plan = {};
	struct unit_tmpdir tmp;
	size_t i;

	unit_tmpdir_enter(&tmp, "shirudo-unit-attach");
	file_of("library", NULL);
	ASSERT_EQ(mkdir("directory", 0700), 0);
	ASSERT_EQ(mkfifo("fifo", 0600), 0);
	for (i = 0; i < ARRAY_SIZE(refused); i++)
		UNIT_CHECK(0, plan_in_dir(refused[i], NULL, NULL, &plan) == -EINVAL,
			   "%s was read", refused[i]);
	/* 4095 bytes, the longest path there is. */
	EXPECT_EQ(plan_in_dir("assert(shirudo.build_id('/shirudo-unit-absent' .. "
			      "string.rep('/a', 2037) .. '/') == nil)", NULL, NULL, &plan), 0);
	attach_plan_free(&plan);
	unlink("library");
	unlink("fifo");
	rmdir("directory");
	unit_tmpdir_leave(&tmp);
}

static void a_run_reads_sixteen_build_ids(void)
{
	struct attach_plan plan = {};
	struct unit_tmpdir tmp;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-attach");
	file_of("library", NULL);
	EXPECT_EQ(plan_in_dir("for i = 1, 16 do shirudo.build_id(dir .. '/library') end "
			      "assert(not pcall(shirudo.build_id, dir .. '/library'))",
			      NULL, NULL, &plan), 0);
	attach_plan_free(&plan);
	/* A path that is refused is no file read. */
	EXPECT_EQ(plan_in_dir("for i = 1, 17 do pcall(shirudo.build_id, 'library') end "
			      "assert(shirudo.build_id(dir .. '/library'))",
			      NULL, NULL, &plan), 0);
	attach_plan_free(&plan);
	unlink("library");
	unit_tmpdir_leave(&tmp);
}

#define READS_TWO_FILES							\
	"assert(shirudo.build_id(dir .. '/library') == '" ELF_TEST_BUILD_ID_HEX "') "	\
	"assert(shirudo.build_id(dir .. '/absent') == nil)"

static void a_run_replays_the_build_ids_another_recorded(void)
{
	struct attach_recorder recorder = {};
	struct attach_recording recording;
	struct attach_plan plan = {};
	struct unit_tmpdir tmp;
	const __u8 *bytes;
	size_t len;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-attach");
	file_of("library", NULL);
	ASSERT_EQ(plan_in_dir(READS_TWO_FILES, &recorder, NULL, &plan), 0);
	attach_plan_free(&plan);
	ASSERT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), 0);
	ASSERT_EQ(attach_recording_parse(bytes, len, &recording), 0);
	EXPECT_UEQ(recording.nr_dumps, 0);
	ASSERT_UEQ(recording.nr_build_ids, 2);
	ASSERT_UEQ(recording.build_ids[0].id_len, ELF_TEST_BUILD_ID_LEN);
	EXPECT_MEMEQ(recording.build_ids[0].id, elf_test_build_id, ELF_TEST_BUILD_ID_LEN);
	EXPECT_UEQ(recording.build_ids[1].id_len, 0);

	/* The replay reads no file: the library is gone, and where none was one is. */
	ASSERT_EQ(unlink("library"), 0);
	file_of("absent", NULL);
	EXPECT_EQ(plan_in_dir(READS_TWO_FILES, NULL, &recording, &plan), 0);
	attach_plan_free(&plan);
	EXPECT_EQ(plan_in_dir("assert(shirudo.build_id(dir .. '/absent') == nil) "
			      "assert(shirudo.build_id(dir .. '/absent') == nil)",
			      NULL, &recording, &plan), 0);
	attach_plan_free(&plan);
	EXPECT_EQ(plan_in_dir("shirudo.build_id(dir .. '/other')", NULL, &recording, &plan),
		  -EINVAL);
	EXPECT_EQ(plan_in_dir("assert(not pcall(shirudo.build_id, dir .. '/other'))",
			      NULL, &recording, &plan), 0);
	attach_plan_free(&plan);
	unlink("absent");
	attach_recorder_free(&recorder);
	unit_tmpdir_leave(&tmp);
}

static void an_interrupted_dump_starts_over(void)
{
	struct link_answer answer = { .info.ifi_index = 9 };
	struct attach_plan plan = {};
	int i;

	fake_link(4, "eth0");
	fake_message(RTM_NEWLINK, NLM_F_MULTI | NLM_F_DUMP_INTR, &answer,
		     sizeof(answer));
	fake_link(6, "eth1");
	fake_done(0);
	ASSERT_EQ(plan_of(EVERY_DEVICE, &plan), 0);
	ASSERT_UEQ(plan.nr_links, 1);
	EXPECT_UEQ(plan.links[0].ifindex, 6);
	EXPECT_UEQ(fake_kernel.sockets, 2);
	attach_plan_free(&plan);

	for (i = 0; i < 6; i++)
		fake_message(RTM_NEWLINK, NLM_F_MULTI | NLM_F_DUMP_INTR,
			     &answer, sizeof(answer));
	EXPECT_EQ(plan_of(EVERY_DEVICE, &plan), -EINVAL);
	EXPECT_UEQ(fake_kernel.sockets, 2 + 5);
}

/* A megabyte of answers in one datagram, the most the exchange reads. */
static void fake_megabyte(void)
{
	static __u8 answer[1U << 20];
	struct nlmsghdr hdr = {
		.nlmsg_len = sizeof(answer),
		.nlmsg_type = RTM_NEWLINK,
		.nlmsg_flags = NLM_F_MULTI,
		.nlmsg_seq = 1,
	};

	memcpy(answer, &hdr, sizeof(hdr));
	fake_datagram(answer, sizeof(answer));
}

#define COUNT_ANSWERS							\
	"local n = 0 "							\
	"for i = 1, 2 do n = n + #shirudo.nl_dump(0, 18, '') end "	\
	"assert(n == 16)"

static void a_run_takes_sixteen_megabytes_of_answers(void)
{
	struct attach_plan plan = {};
	int i;

	for (i = 0; i < 16; i++) {
		fake_megabyte();
		if (i == 7)
			fake_done(0);
	}
	fake_done(0);
	EXPECT_EQ(plan_after(COUNT_ANSWERS, &plan), 0);
	attach_plan_free(&plan);

	for (i = 0; i < 16; i++) {
		fake_megabyte();
		if (i == 7)
			fake_done(0);
	}
	fake_link(4, "eth0");
	EXPECT_EQ(plan_after(COUNT_ANSWERS, &plan), -EINVAL);
}

#define ANSWERS_PAID	5000

/* Each answer takes 400 instructions, two million in all. */
static void a_dump_pays_for_the_work_on_its_answers(void)
{
	static struct nlmsghdr answers[ANSWERS_PAID];
	struct attach_plan plan = {};
	int i;

	for (i = 0; i < ANSWERS_PAID; i++)
		answers[i] = (struct nlmsghdr){
			NLMSG_HDRLEN, RTM_NEWLINK, NLM_F_MULTI, 1, 0,
		};
	fake_datagram(answers, sizeof(answers));
	fake_done(0);
	EXPECT_EQ(plan_after("for _, msg in ipairs(shirudo.nl_dump(0, 18, '')) do "
			     "for i = 1, 400 do end end", &plan), 0);
	attach_plan_free(&plan);

	EXPECT_EQ(plan_after("for n = 1, 5000 do for i = 1, 400 do end end",
			     &plan), -EINVAL);
}

static const struct attach_export_link found[] = {
	{ .program = "xdp_main", .ifindex = 3, .state = "attached" },
	{ .program = "xdp_main", .ifindex = 7, .state = "refused",
	  .reason = "Device or resource busy" },
};

/* What the export function of the text returns over the links, in out. */
static int export_of(const char *text, const struct attach_export_link *links,
		     __u32 nr_links, size_t max_bytes, char *out, size_t size)
{
	struct attach_source source = {
		.name = "unit.lua", .text = text, .len = strlen(text),
	};
	struct attach_script script = {
		.sources = &source,
		.nr_sources = 1,
		.entrypoint = "attach",
		.export = "export",
		.programs = programs,
		.nr_programs = ARRAY_SIZE(programs),
	};
	char *body = NULL;
	size_t len = 0;
	int ret;

	ret = attach_script_export(&script, NULL, links, nr_links, max_bytes,
				   &body, &len);
	if (ret)
		return ret;
	if (strlen(body) != len || strscpy(out, body, size) < 0)
		ret = -E2BIG;
	xfree(body, len + 1);
	return ret;
}

#define EXPORT(body)	"function export(input) " body " end"
#define ANY_VALUE(key, value)						\
	"{\"kvlistValue\":{\"values\":[{\"key\":\"" key "\",\"value\":" value "}]}}"

static void an_export_function_reads_its_programs_and_the_links_found(void)
{
	char out[256];

	ASSERT_EQ(export_of(EXPORT("local a, p = input.attached, input.programs "
				   "assert(input.schema == 1 and input.reason == nil) "
				   "assert(#p == 2 and p[1].name == 'xdp_main') "
				   "assert(p[2].section == 'kprobe' and #a == 2) "
				   "assert(a[1].program == 'xdp_main' and a[1].ifindex == 3) "
				   "assert(a[1].state == 'attached' and a[1].reason == nil) "
				   "assert(a[2].ifindex == 7 and a[2].state == 'refused') "
				   "assert(a[2].reason == 'Device or resource busy') "
				   "return { links = #a }"),
			    found, ARRAY_SIZE(found), 4096, out, sizeof(out)), 0);
	EXPECT_STREQ(out, ANY_VALUE("links", "{\"intValue\":\"2\"}"));

	ASSERT_EQ(export_of(EXPORT("return { links = #input.attached }"), NULL, 0,
			    4096, out, sizeof(out)), 0);
	EXPECT_STREQ(out, ANY_VALUE("links", "{\"intValue\":\"0\"}"));
}

/* A link into a file has its file where one on a device has its ifindex. */
static void an_export_function_reads_the_links_into_files(void)
{
	static const struct attach_export_link in_files[] = {
		{ .program = "on_call", .in_file = true, .file = "/usr/lib/libssl.so.3",
		  .build_id = "9512711d", .offset = 0x35920, .cookie = 1ULL << 53,
		  .state = "attached" },
		{ .program = "xdp_main", .ifindex = 3, .state = "attached" },
		{ .in_file = true, .offset = 64, .state = "unplanned",
		  .reason = "not in the plan" },
	};
	char out[256];

	ASSERT_EQ(export_of(EXPORT("local a = input.attached "
				   "assert(#a == 3 and a[1].program == 'on_call') "
				   "assert(a[1].file == '/usr/lib/libssl.so.3') "
				   "assert(a[1].build_id == '9512711d' and a[1].ifindex == nil) "
				   "assert(a[1].offset == 0x35920 and a[1].cookie == 2 ^ 53) "
				   "assert(a[1].state == 'attached' and a[1].reason == nil) "
				   "assert(a[2].ifindex == 3 and a[2].file == nil) "
				   "assert(a[2].offset == nil and a[2].cookie == nil) "
				   "assert(a[3].program == nil and a[3].file == nil) "
				   "assert(a[3].build_id == nil and a[3].offset == 64) "
				   "assert(a[3].cookie == 0 and a[3].state == 'unplanned') "
				   "return { links = #a }"),
			    in_files, ARRAY_SIZE(in_files), 4096, out, sizeof(out)), 0);
	EXPECT_STREQ(out, ANY_VALUE("links", "{\"intValue\":\"3\"}"));
}

static void an_export_function_dumps_as_the_plan_does(void)
{
	char out[256];

	fake_link(4, "eth0");
	fake_link(2, "bond0");
	fake_done(0);
	ASSERT_EQ(export_of(EXPORT("local n = 0 "
				   "for _, msg in ipairs(shirudo.nl_dump(0, 18, '')) do "
				   "n = n + msg:u32(4) end "
				   "return { sum = n }"),
			    NULL, 0, 4096, out, sizeof(out)), 0);
	EXPECT_STREQ(out, ANY_VALUE("sum", "{\"intValue\":\"6\"}"));
}

static void a_script_that_names_no_export_function_exports_nothing(void)
{
	static const char text[] = EXPORT("return {}");
	struct attach_source source = {
		.name = "unit.lua", .text = text, .len = sizeof(text) - 1,
	};
	struct attach_script script = {
		.sources = &source,
		.nr_sources = 1,
		.entrypoint = "attach",
		.programs = programs,
		.nr_programs = ARRAY_SIZE(programs),
	};
	char *body = NULL;
	size_t len = 0;

	EXPECT_EQ(attach_script_export(&script, NULL, found, ARRAY_SIZE(found), 4096,
				       &body, &len), -ENODATA);
	EXPECT_TRUE(!body && !len);
}

static void an_export_function_that_fails_exports_nothing(void)
{
	char out[256] = "untouched";

	EXPECT_EQ(export_of(BODY("return { links = {} }"), NULL, 0, 4096, out,
			    sizeof(out)), -EINVAL);
	EXPECT_EQ(export_of(EXPORT("error('no')"), NULL, 0, 4096, out,
			    sizeof(out)), -EINVAL);
	EXPECT_EQ(export_of(EXPORT("while true do end"), NULL, 0, 4096, out,
			    sizeof(out)), -EINVAL);
	EXPECT_EQ(export_of(EXPORT("return 'text'"), NULL, 0, 4096, out,
			    sizeof(out)), -EINVAL);
	EXPECT_EQ(export_of(EXPORT("return nil"), NULL, 0, 4096, out,
			    sizeof(out)), -EINVAL);
	EXPECT_EQ(export_of(EXPORT("return { f = function() end }"), NULL, 0,
			    4096, out, sizeof(out)), -EINVAL);
	EXPECT_EQ(export_of(EXPORT("return { [{}] = 1 }"), NULL, 0, 4096, out,
			    sizeof(out)), -EINVAL);
	EXPECT_STREQ(out, "untouched");
}

static void a_table_past_the_size_of_a_record_is_refused(void)
{
	static const char text[] = EXPORT("return { text = string.rep('x', 200) }");
	char out[512];

	EXPECT_EQ(export_of(text, NULL, 0, 128, out, sizeof(out)), -EINVAL);
	EXPECT_EQ(export_of(text, NULL, 0, 512, out, sizeof(out)), 0);
}

static void the_same_table_is_the_same_bytes_in_every_run(void)
{
	static const char text[] =
		EXPORT("local t = {} "
		       "for i = 1, 40 do t['k' .. (i * 37) % 101] = i end "
		       "return t");
	char first[4096], again[4096];
	int i;

	ASSERT_EQ(export_of(text, NULL, 0, 8192, first, sizeof(first)), 0);
	for (i = 0; i < 4; i++) {
		ASSERT_EQ(export_of(text, NULL, 0, 8192, again, sizeof(again)), 0);
		EXPECT_STREQ(again, first);
	}
}

#define LINKS_PAID	20000

/* Each link takes 70 instructions and more, 1.4 million in all. */
static void a_link_pays_for_the_work_of_reading_it(void)
{
	static const char text[] =
		EXPORT("for _, link in ipairs(input.attached) do "
		       "for i = 1, 70 do end; end "
		       "return {}");
	static struct attach_export_link links[LINKS_PAID];
	char out[64];
	int i;

	for (i = 0; i < LINKS_PAID; i++)
		links[i] = found[0];
	EXPECT_EQ(export_of(text, links, LINKS_PAID, 4096, out, sizeof(out)), 0);

	EXPECT_EQ(export_of(EXPORT("for n = 1, 20000 do for i = 1, 70 do end; end "
				   "return {}"),
			    NULL, 0, 4096, out, sizeof(out)), -EINVAL);
}

static void numbers_become_little_endian_bytes(void)
{
	struct attach_plan plan = {};

	EXPECT_EQ(plan_after("assert(shirudo.u16le(0x1234) == '\\52\\18') "
			     "assert(shirudo.u16le(65535) == '\\255\\255') "
			     "assert(shirudo.u32le(0x12345678) == '\\120\\86\\52\\18') "
			     "assert(shirudo.u32le(4294967295) == '\\255\\255\\255\\255') "
			     "assert(shirudo.u32le(0) == '\\0\\0\\0\\0') "
			     "assert(not pcall(shirudo.u16le, 65536)) "
			     "assert(not pcall(shirudo.u16le, -1)) "
			     "assert(not pcall(shirudo.u16le, 1.5)) "
			     "assert(not pcall(shirudo.u32le, 4294967296)) "
			     "assert(not pcall(shirudo.u32le, 0 / 0)) "
			     "assert(not pcall(shirudo.u32le, 'x'))", &plan), 0);
	attach_plan_free(&plan);
}

/* What reaches the system stays out of an attach script as out of a decoder. */
static void a_script_reads_the_node_through_dumps_and_build_ids_alone(void)
{
	struct attach_plan plan = {};

	EXPECT_EQ(plan_after("assert(io == nil and os == nil and require == nil) "
			     "assert(load == nil and ffi == nil and jit == nil) "
			     "for name in pairs(shirudo) do "
			     "assert(name == 'nl_dump' or name == 'build_id' or "
			     "name == 'u16le' or name == 'u32le') "
			     "end", &plan), 0);
	attach_plan_free(&plan);
}

static void a_decoder_slot_has_no_attribute_methods(void)
{
	static const char source[] = "return slot.attr == nil and slot.len == nil";
	static const __u8 bytes[4];
	struct lua_sandbox sb;

	ASSERT_EQ(lua_sandbox_open(&sb, "unit"), 0);
	lua_push_slot(sb.L, bytes, sizeof(bytes));
	lua_setglobal(sb.L, "slot");
	ASSERT_EQ(lua_sandbox_load(&sb, source, sizeof(source) - 1, "=unit"), 0);
	EXPECT_TRUE(lua_toboolean(sb.L, -1));
	lua_sandbox_close(&sb);
}

static const struct prog_spec fixture_specs[] = {
	{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_XDP },
	{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_RAW_TRACEPOINT },
};

static void a_upatch_script_opens_with_its_sources_and_programs(void)
{
	struct upatch_attach_script script;
	struct attach_upatch_script s;
	struct attach_fixture f;
	struct upatch u;

	attach_load(&f, &script);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	ASSERT_EQ(attach_script_open(&u, fixture_specs, 2, &s), 0);
	EXPECT_STREQ(s.script.entrypoint, "attach");
	EXPECT_TRUE(!s.script.export);
	ASSERT_UEQ(s.script.nr_sources, 2);
	EXPECT_STREQ(s.script.sources[0].name, "lib/net.lua");
	EXPECT_UEQ(s.script.sources[0].len, sizeof(f.first));
	EXPECT_MEMEQ(s.script.sources[0].text, f.first, sizeof(f.first));
	EXPECT_STREQ(s.script.sources[1].name, "attach.lua");
	EXPECT_UEQ(s.script.sources[1].len, sizeof(f.second));
	EXPECT_MEMEQ(s.script.sources[1].text, f.second, sizeof(f.second));
	ASSERT_UEQ(s.script.nr_programs, 2);
	EXPECT_STREQ(s.script.programs[0].name, "fw_xdp");
	EXPECT_STREQ(s.script.programs[0].section, "xdp.frags");
	EXPECT_EQ(s.script.programs[0].site, ATTACH_SITE_DEVICE);
	EXPECT_STREQ(s.script.programs[1].name, "see_open");
	EXPECT_STREQ(s.script.programs[1].section, "fentry/vfs_open");
	EXPECT_EQ(s.script.programs[1].site, ATTACH_SITE_NONE);
	attach_script_close(&s);
	EXPECT_TRUE(!s.strings && !s.sources && !s.programs);
	upatch_close(&u);
}

static void a_upatch_script_opens_with_the_function_it_exports_with(void)
{
	struct upatch_attach_script script;
	struct attach_upatch_script s;
	struct attach_fixture f;
	struct upatch u;

	attach_load(&f, &script);
	strscpy_literal(script.export, "export");
	attach_header(&f, &script);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	ASSERT_EQ(attach_script_open(&u, fixture_specs, 2, &s), 0);
	EXPECT_STREQ(s.script.entrypoint, "attach");
	EXPECT_STREQ(s.script.export, "export");
	EXPECT_STREQ(s.script.sources[0].name, "lib/net.lua");
	EXPECT_STREQ(s.script.programs[1].section, "fentry/vfs_open");
	attach_script_close(&s);
	upatch_close(&u);
}

static void a_serializer_of_the_xdp_kind_is_no_device_program(void)
{
	const struct prog_spec specs[] = {
		{ .role = UPATCH_PROG_ROLE_SERIALIZER, .kind = UPATCH_ATTACH_XDP },
		{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_XDP },
	};
	struct upatch_attach_script script;
	struct attach_upatch_script s;
	struct attach_fixture f;
	struct upatch u;

	attach_load(&f, &script);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	ASSERT_EQ(attach_script_open(&u, specs, 2, &s), 0);
	EXPECT_EQ(s.script.programs[0].site, ATTACH_SITE_NONE);
	EXPECT_EQ(s.script.programs[1].site, ATTACH_SITE_DEVICE);
	attach_script_close(&s);
	upatch_close(&u);
}

static void a_uprobe_program_without_a_binary_goes_into_the_files_of_a_plan(void)
{
	const struct prog_spec specs[] = {
		{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_URETPROBE_PLAN },
		{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_UPROBE },
	};
	const struct prog_spec serializer[] = {
		{ .role = UPATCH_PROG_ROLE_SERIALIZER, .kind = UPATCH_ATTACH_UPROBE_PLAN },
		{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_UPROBE_PLAN },
	};
	struct upatch_attach_script script;
	struct attach_upatch_script s;
	struct attach_fixture f;
	struct upatch u;

	attach_load(&f, &script);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	ASSERT_EQ(attach_script_open(&u, specs, 2, &s), 0);
	EXPECT_EQ(s.script.programs[0].site, ATTACH_SITE_FILE);
	EXPECT_EQ(s.script.programs[1].site, ATTACH_SITE_NONE);
	attach_script_close(&s);
	ASSERT_EQ(attach_script_open(&u, serializer, 2, &s), 0);
	EXPECT_EQ(s.script.programs[0].site, ATTACH_SITE_NONE);
	EXPECT_EQ(s.script.programs[1].site, ATTACH_SITE_FILE);
	attach_script_close(&s);
	upatch_close(&u);
}

static void a_script_names_the_programs_of_the_table_or_is_refused(void)
{
	struct upatch_attach_script script;
	struct attach_upatch_script s;
	struct attach_fixture f;
	struct upatch u;

	attach_load(&f, &script);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_EQ(attach_script_open(&u, fixture_specs, 1, &s), -EINVAL);
	EXPECT_TRUE(!s.strings && !s.script.nr_sources);
	EXPECT_EQ(attach_script_open(&u, fixture_specs, 3, &s), -EINVAL);
	EXPECT_EQ(attach_script_open(&u, fixture_specs, 0, &s), -EINVAL);
	upatch_close(&u);

	attach_load(&f, &script);
	f.xdp_section[3] = '\0';
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_EQ(attach_script_open(&u, fixture_specs, 2, &s), -EINVAL);
	EXPECT_TRUE(!s.strings && !s.sources && !s.programs);
	upatch_close(&u);
}

static void a_script_orders_tcx_programs_or_is_refused(void)
{
	const struct prog_spec tcx[] = {
		{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_TCX_EGRESS },
		{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_RAW_TRACEPOINT },
	};
	struct attach_upatch_script s;
	struct order_fixture f;
	struct upatch u;

	order_load(&f);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	ASSERT_EQ(attach_script_open(&u, tcx, 2, &s), 0);
	EXPECT_EQ(s.script.programs[0].site, ATTACH_SITE_DEVICE);
	attach_script_close(&s);
	EXPECT_EQ(attach_script_open(&u, fixture_specs, 2, &s), -EINVAL);
	EXPECT_TRUE(!s.strings && !s.sources && !s.programs);
	upatch_close(&u);
}

static void a_upatch_without_a_script_has_none_to_open(void)
{
	struct upatch_attach_script script;
	struct attach_upatch_script s;
	struct attach_fixture f;
	struct upatch u;

	attach_load(&f, &script);
	f.dir[2] = f.dir[1];
	f.trailer.dir_off = cpu_to_le32(offsetof(struct attach_fixture, dir[2]) -
					ATTACH_DATA_OFF);
	f.trailer.nr_sections = cpu_to_le32(1);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_TRUE(upatch_name_signed(&u));
	EXPECT_EQ(attach_script_open(&u, fixture_specs, 2, &s), -ENOENT);
	upatch_close(&u);
}

static void a_link_of_the_plan_is_found_by_program_and_device(void)
{
	struct attach_plan plan = {};
	const struct attach_link *link;

	EXPECT_TRUE(!attach_plan_find(&plan, 0, 7));
	ASSERT_EQ(plan_returned("{ links = {"
				" { program = 'xdp_main', ifindex = 7 },"
				" { program = 'xdp_main', ifindex = 3,"
				"   on_refusal = 'skip' } } }", &plan), 0);
	link = attach_plan_find(&plan, 0, 3);
	ASSERT_TRUE(link);
	EXPECT_TRUE(link->skip_refused);
	link = attach_plan_find(&plan, 0, 7);
	ASSERT_TRUE(link);
	EXPECT_FALSE(link->skip_refused);
	EXPECT_TRUE(!attach_plan_find(&plan, 0, 5));
	EXPECT_TRUE(!attach_plan_find(&plan, 1, 7));
	attach_plan_free(&plan);
}

static int pin_add(struct attach_pins *pins, __u32 pin, __u32 program,
		   __u32 ifindex, __u32 away)
{
	return attach_pins_add(pins, &(struct attach_pinned){
		.pin = pin, .program = program, .ifindex = ifindex,
		.away = away,
	});
}

static void pinned_links_are_found_by_program_and_device(void)
{
	struct attach_pins pins = {};
	__u32 i;

	EXPECT_FALSE(attach_pins_hold(&pins, 0, 7));
	ASSERT_EQ(pin_add(&pins, 0, 0, 7, 0), 0);
	ASSERT_EQ(pin_add(&pins, 4, 0, 3, 0), 0);
	ASSERT_EQ(pin_add(&pins, 2, 1, 9, 0), 0);
	EXPECT_TRUE(attach_pins_hold(&pins, 0, 3));
	EXPECT_TRUE(attach_pins_hold(&pins, 0, 7));
	EXPECT_TRUE(attach_pins_hold(&pins, 1, 9));
	EXPECT_FALSE(attach_pins_hold(&pins, 0, 9));
	EXPECT_FALSE(attach_pins_hold(&pins, 1, 7));
	/* One added after a lookup sorted the others is found as well. */
	for (i = 0; i < 40; i++)
		ASSERT_EQ(pin_add(&pins, 10 + i, 2, 100 - i, 0), 0);
	EXPECT_TRUE(attach_pins_hold(&pins, 2, 61));
	EXPECT_TRUE(attach_pins_hold(&pins, 0, 3));
	EXPECT_FALSE(attach_pins_hold(&pins, 2, 60));
	attach_pins_free(&pins);
	EXPECT_TRUE(!pins.links && !pins.nr_links);
}

#define TWO_LINKS	"{ links = { { program = 'xdp_main', ifindex = 7 }," \
			" { program = 'xdp_main', ifindex = 3 } } }"

static void a_plan_is_applied_when_the_pins_are_its_links(void)
{
	struct attach_plan plan = {}, none = {};
	struct attach_pins pins = {};

	EXPECT_TRUE(attach_plan_applied(&none, &pins));
	ASSERT_EQ(plan_returned(TWO_LINKS, &plan), 0);
	EXPECT_FALSE(attach_plan_applied(&plan, &pins));
	ASSERT_EQ(pin_add(&pins, 0, 0, 7, 0), 0);
	EXPECT_FALSE(attach_plan_applied(&plan, &pins));
	ASSERT_EQ(pin_add(&pins, 1, 0, 3, 0), 0);
	EXPECT_TRUE(attach_plan_applied(&plan, &pins));
	EXPECT_FALSE(attach_plan_applied(&none, &pins));
	attach_pins_free(&pins);
	attach_plan_free(&plan);
}

static void a_plan_is_not_applied_with_a_link_it_does_not_name(void)
{
	struct attach_plan plan = {};
	struct attach_pins pins = {};

	ASSERT_EQ(plan_returned(TWO_LINKS, &plan), 0);
	ASSERT_EQ(pin_add(&pins, 0, 0, 7, 0), 0);
	ASSERT_EQ(pin_add(&pins, 1, 0, 3, 0), 0);
	ASSERT_EQ(pin_add(&pins, 2, 0, 5, 0), 0);
	EXPECT_FALSE(attach_plan_applied(&plan, &pins));
	attach_pins_free(&pins);

	/* The same device under another program is another link. */
	ASSERT_EQ(pin_add(&pins, 0, 1, 7, 0), 0);
	ASSERT_EQ(pin_add(&pins, 1, 0, 3, 0), 0);
	EXPECT_FALSE(attach_plan_applied(&plan, &pins));
	attach_pins_free(&pins);
	attach_plan_free(&plan);
}

static void a_plan_is_not_applied_with_the_link_of_a_gone_device(void)
{
	struct attach_plan plan = {};
	struct attach_pins pins = {};

	ASSERT_EQ(plan_returned(TWO_LINKS, &plan), 0);
	ASSERT_EQ(pin_add(&pins, 0, 0, 7, 0), 0);
	ASSERT_EQ(pin_add(&pins, 1, 0, 3, 0), 0);
	ASSERT_EQ(pin_add(&pins, 2, 0, 0, 0), 0);
	EXPECT_FALSE(attach_plan_applied(&plan, &pins));
	attach_pins_free(&pins);
	attach_plan_free(&plan);
}

static void two_links_of_a_program_that_read_as_on_one_device_are_ambiguous(void)
{
	struct attach_pins pins = {};
	__u32 i;

	ASSERT_EQ(pin_add(&pins, 0, 0, 7, 0), 0);
	ASSERT_EQ(pin_add(&pins, 1, 1, 7, 0), 0);
	ASSERT_EQ(pin_add(&pins, 2, 0, 0, 7), 0);
	ASSERT_EQ(pin_add(&pins, 3, 0, 0, 0), 0);
	ASSERT_EQ(pin_add(&pins, 4, 0, 0, 0), 0);
	for (i = 0; i < pins.nr_links; i++)
		EXPECT_FALSE(attach_pin_ambiguous(&pins, i));
	ASSERT_EQ(pin_add(&pins, 5, 0, 7, 0), 0);
	EXPECT_TRUE(attach_pin_ambiguous(&pins, 0));
	EXPECT_TRUE(attach_pin_ambiguous(&pins, 5));
	for (i = 1; i < 5; i++)
		EXPECT_FALSE(attach_pin_ambiguous(&pins, i));
	attach_pins_free(&pins);
}

static void a_link_is_confirmed_on_a_device_of_the_plan_that_is_its_alone(void)
{
	struct attach_plan plan = {};
	struct attach_pins pins = {};

	ASSERT_EQ(plan_returned(TWO_LINKS, &plan), 0);
	ASSERT_EQ(pin_add(&pins, 0, 0, 7, 0), 0);
	ASSERT_EQ(pin_add(&pins, 1, 0, 3, 0), 0);
	ASSERT_EQ(pin_add(&pins, 2, 0, 5, 0), 0);
	ASSERT_EQ(pin_add(&pins, 3, 0, 0, 7), 0);
	ASSERT_EQ(pin_add(&pins, 4, 0, 0, 0), 0);
	ASSERT_EQ(pin_add(&pins, 5, 1, 7, 0), 0);
	EXPECT_TRUE(attach_pin_confirmed(&plan, &pins, 0));
	EXPECT_TRUE(attach_pin_confirmed(&plan, &pins, 1));
	/* A device no link of the plan names, one away, one gone, another program. */
	EXPECT_FALSE(attach_pin_confirmed(&plan, &pins, 2));
	EXPECT_FALSE(attach_pin_confirmed(&plan, &pins, 3));
	EXPECT_FALSE(attach_pin_confirmed(&plan, &pins, 4));
	EXPECT_FALSE(attach_pin_confirmed(&plan, &pins, 5));

	/* A second link that reads as on device 7: one of the two is elsewhere. */
	ASSERT_EQ(pin_add(&pins, 6, 0, 7, 0), 0);
	EXPECT_FALSE(attach_pin_confirmed(&plan, &pins, 0));
	EXPECT_FALSE(attach_pin_confirmed(&plan, &pins, 6));
	EXPECT_TRUE(attach_pin_confirmed(&plan, &pins, 1));
	attach_pins_free(&pins);
	attach_plan_free(&plan);
}

static void a_plan_is_applied_beside_the_link_of_a_device_that_is_away(void)
{
	struct attach_plan plan = {}, none = {};
	struct attach_pins pins = {};

	ASSERT_EQ(pin_add(&pins, 0, 0, 0, 7), 0);
	EXPECT_TRUE(attach_plan_applied(&none, &pins));
	EXPECT_FALSE(attach_pins_hold(&pins, 0, 7));
	ASSERT_EQ(plan_returned(TWO_LINKS, &plan), 0);
	EXPECT_FALSE(attach_plan_applied(&plan, &pins));
	ASSERT_EQ(pin_add(&pins, 1, 0, 7, 0), 0);
	ASSERT_EQ(pin_add(&pins, 2, 0, 3, 0), 0);
	EXPECT_TRUE(attach_plan_applied(&plan, &pins));
	attach_pins_free(&pins);
	attach_plan_free(&plan);
}

/* Links that share a place sort by where their device is, then by pin. */
static void pinned_links_sort_into_one_order(void)
{
	static const __u32 order[][4] = {
		{ 6, 0, 0, 2 }, { 5, 0, 0, 9 }, { 8, 0, 0, 9 }, { 1, 0, 3, 0 },
		{ 4, 0, 3, 0 }, { 0, 0, 7, 0 }, { 2, 1, 3, 0 }, { 3, 1, 9, 0 },
	};
	static const __u32 added[] = { 5, 3, 7, 0, 2, 6, 4, 1 };
	struct attach_pins pins = {};
	__u32 i;

	attach_pins_sort(&pins);
	for (i = 0; i < ARRAY_SIZE(added); i++) {
		const __u32 *link = order[added[i]];

		ASSERT_EQ(pin_add(&pins, link[0], link[1], link[2], link[3]), 0);
	}
	attach_pins_sort(&pins);
	ASSERT_UEQ(pins.nr_links, ARRAY_SIZE(order));
	for (i = 0; i < ARRAY_SIZE(order); i++) {
		EXPECT_UEQ(pins.links[i].pin, order[i][0]);
		EXPECT_UEQ(pins.links[i].program, order[i][1]);
		EXPECT_UEQ(pins.links[i].ifindex, order[i][2]);
		EXPECT_UEQ(pins.links[i].away, order[i][3]);
	}
	EXPECT_TRUE(attach_pins_hold(&pins, 0, 3));
	EXPECT_TRUE(attach_pins_hold(&pins, 1, 9));
	EXPECT_FALSE(attach_pins_hold(&pins, 1, 7));
	attach_pins_free(&pins);
}

static void a_pinned_link_keeps_its_link_id(void)
{
	struct attach_pins pins = {};

	ASSERT_EQ(attach_pins_add(&pins, &(struct attach_pinned){
		.pin = 2, .link_id = 41, .program = 1, .ifindex = 7,
	}), 0);
	ASSERT_EQ(pin_add(&pins, 0, 0, 7, 0), 0);
	attach_pins_sort(&pins);
	EXPECT_UEQ(pins.links[0].link_id, 0);
	EXPECT_UEQ(pins.links[1].link_id, 41);
	attach_pins_free(&pins);
}

static const struct unit_case cases[] = {
	UNIT_CASE(a_script_returns_its_plan),
	UNIT_CASE(a_script_reads_the_rodata_of_its_upatch),
	UNIT_CASE(a_script_without_a_upatch_reads_an_empty_rodata),
	UNIT_CASE(the_script_reads_why_it_runs_and_its_programs),
	UNIT_CASE(sources_load_in_order_into_one_state),
	UNIT_CASE(a_script_that_fails_returns_no_plan),
	UNIT_CASE(a_plan_shirudo_cannot_carry_out_is_refused),
	UNIT_CASE(a_plan_names_the_entries_its_maps_need),
	UNIT_CASE(a_list_of_entries_with_weak_values_is_read_whole),
	UNIT_CASE(map_entries_shirudo_cannot_write_are_refused),
	UNIT_CASE(a_plan_encodes_what_is_no_string_by_the_types_of_its_map),
	UNIT_CASE(a_table_leaves_what_it_does_not_name_zero),
	UNIT_CASE(a_whole_number_goes_in_when_its_type_holds_it),
	UNIT_CASE(a_table_names_members_and_a_list_fits_its_array),
	UNIT_CASE(bitfields_pointers_and_floats_are_not_encoded),
	UNIT_CASE(a_map_without_a_type_takes_bytes_alone),
	UNIT_CASE(encoded_entries_count_toward_the_bytes_of_a_plan),
	UNIT_CASE(a_plan_names_the_maps_it_owns),
	UNIT_CASE(a_plan_names_the_files_it_labels),
	UNIT_CASE(a_label_names_the_build_its_files_must_have),
	UNIT_CASE(labels_shirudo_cannot_set_are_refused),
	UNIT_CASE(a_plan_holds_as_many_labels_as_the_cap),
	UNIT_CASE(a_upatch_without_the_policy_maps_labels_no_file),
	UNIT_CASE(a_plan_is_reported_as_links_map_entries_owned_maps_and_labels),
	UNIT_CASE(a_plan_without_links_or_maps_is_reported_as_none),
	UNIT_CASE(a_report_cuts_a_long_key_or_value_and_json_does_not),
	UNIT_CASE(owned_maps_shirudo_cannot_name_are_refused),
	UNIT_CASE(a_plan_holds_as_many_map_entries_and_maps_as_the_caps),
	UNIT_CASE(the_keys_and_values_of_a_plan_are_four_megabytes),
	UNIT_CASE(a_name_two_programs_share_names_neither),
	UNIT_CASE(a_plan_holds_as_many_links_as_the_cap),
	UNIT_CASE(a_link_puts_a_program_into_a_file),
	UNIT_CASE(a_link_into_a_file_takes_the_longest_of_each_field),
	UNIT_CASE(a_link_into_a_file_shirudo_cannot_make_is_refused),
	UNIT_CASE(the_links_into_files_come_in_one_order),
	UNIT_CASE(a_plan_names_a_link_into_a_file_once),
	UNIT_CASE(a_plan_holds_as_many_links_into_files_as_the_cap),
	UNIT_CASE(a_report_lists_the_links_into_files_in_a_section_of_their_own),
	UNIT_CASE(a_dump_hands_the_script_each_answer),
	UNIT_CASE(a_run_replays_the_dumps_another_recorded),
	UNIT_CASE(a_replay_fails_on_a_dump_its_recording_lacks),
	UNIT_CASE(a_recorder_keeps_the_dumps_of_a_run_that_fails),
	UNIT_CASE(the_answers_of_a_recording_pay_for_the_work_of_reading_them),
	UNIT_CASE(an_answer_is_read_by_offset_and_by_attribute),
	UNIT_CASE(a_request_is_only_ever_a_read),
	UNIT_CASE(a_dump_that_fails_is_an_error_of_the_script),
	UNIT_CASE(a_run_makes_sixteen_dumps),
	UNIT_CASE(a_script_reads_the_build_id_of_a_file),
	UNIT_CASE(a_build_id_is_read_in_the_root_a_run_is_given),
	UNIT_CASE(a_build_id_is_of_a_regular_file_at_an_absolute_path),
	UNIT_CASE(a_run_reads_sixteen_build_ids),
	UNIT_CASE(a_run_replays_the_build_ids_another_recorded),
	UNIT_CASE(an_interrupted_dump_starts_over),
	UNIT_CASE(a_run_takes_sixteen_megabytes_of_answers),
	UNIT_CASE(a_dump_pays_for_the_work_on_its_answers),
	UNIT_CASE(an_export_function_reads_its_programs_and_the_links_found),
	UNIT_CASE(an_export_function_reads_the_links_into_files),
	UNIT_CASE(an_export_function_dumps_as_the_plan_does),
	UNIT_CASE(a_script_that_names_no_export_function_exports_nothing),
	UNIT_CASE(an_export_function_that_fails_exports_nothing),
	UNIT_CASE(a_table_past_the_size_of_a_record_is_refused),
	UNIT_CASE(the_same_table_is_the_same_bytes_in_every_run),
	UNIT_CASE(a_link_pays_for_the_work_of_reading_it),
	UNIT_CASE(numbers_become_little_endian_bytes),
	UNIT_CASE(a_script_reads_the_node_through_dumps_and_build_ids_alone),
	UNIT_CASE(a_decoder_slot_has_no_attribute_methods),
	UNIT_CASE(a_upatch_script_opens_with_its_sources_and_programs),
	UNIT_CASE(a_upatch_script_opens_with_the_function_it_exports_with),
	UNIT_CASE(a_serializer_of_the_xdp_kind_is_no_device_program),
	UNIT_CASE(a_uprobe_program_without_a_binary_goes_into_the_files_of_a_plan),
	UNIT_CASE(a_script_names_the_programs_of_the_table_or_is_refused),
	UNIT_CASE(a_script_orders_tcx_programs_or_is_refused),
	UNIT_CASE(a_upatch_without_a_script_has_none_to_open),
	UNIT_CASE(a_link_of_the_plan_is_found_by_program_and_device),
	UNIT_CASE(pinned_links_are_found_by_program_and_device),
	UNIT_CASE(a_plan_is_applied_when_the_pins_are_its_links),
	UNIT_CASE(a_plan_is_not_applied_with_a_link_it_does_not_name),
	UNIT_CASE(a_plan_is_not_applied_with_the_link_of_a_gone_device),
	UNIT_CASE(a_plan_is_applied_beside_the_link_of_a_device_that_is_away),
	UNIT_CASE(two_links_of_a_program_that_read_as_on_one_device_are_ambiguous),
	UNIT_CASE(a_link_is_confirmed_on_a_device_of_the_plan_that_is_its_alone),
	UNIT_CASE(pinned_links_sort_into_one_order),
	UNIT_CASE(a_pinned_link_keeps_its_link_id),
	{}
};

UNIT_SUITE(attach, cases);

// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/upatch.h>

#include "tcx.h"
#include "unit.h"
#include "xdp.h"

static struct tcx_chain chain_of(const __u32 *link_ids, __u32 count)
{
	struct tcx_chain chain = { .count = count, .revision = 1 };

	memcpy(chain.link_ids, link_ids, count * sizeof(*link_ids));
	return chain;
}

static void a_kind_names_its_direction(void)
{
	EXPECT_EQ(tcx_attach_type(UPATCH_ATTACH_TCX_INGRESS), BPF_TCX_INGRESS);
	EXPECT_EQ(tcx_attach_type(UPATCH_ATTACH_TCX_EGRESS), BPF_TCX_EGRESS);
}

static void a_link_goes_before_the_first_that_sorts_after_it(void)
{
	struct tcx_chain chain = chain_of((__u32[]){ 11, 12, 13 }, 3);
	struct tcx_members members = {};

	ASSERT_EQ(tcx_members_add(&members, "b", 0, 11), 0);
	ASSERT_EQ(tcx_members_add(&members, "b", 2, 12), 0);
	ASSERT_EQ(tcx_members_add(&members, "d", 0, 13), 0);

	EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "a", 5), 11);
	EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "b", 1), 12);
	EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "c", 0), 13);
	EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "b", 3), 13);
	EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "e", 0), 0);
	tcx_members_free(&members);
}

static void names_order_as_bytes_not_as_numbers(void)
{
	struct tcx_chain chain = chain_of((__u32[]){ 7, 8 }, 2);
	struct tcx_members members = {};

	ASSERT_EQ(tcx_members_add(&members, "fw-10", 0, 7), 0);
	ASSERT_EQ(tcx_members_add(&members, "fw-9", 0, 8), 0);

	EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "fw-2", 0), 8);
	EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "fw", 0), 7);
	EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "fw-90", 0), 0);
	tcx_members_free(&members);
}

static void a_link_of_no_upatch_is_passed_over(void)
{
	struct tcx_chain chain = chain_of((__u32[]){ 40, 0, 41, 42 }, 4);
	struct tcx_members members = {};

	ASSERT_EQ(tcx_members_add(&members, "m", 0, 41), 0);

	EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "a", 0), 41);
	EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "z", 0), 0);
	tcx_members_free(&members);
}

static void an_empty_chain_or_table_takes_the_link_at_the_end(void)
{
	struct tcx_chain held = chain_of((__u32[]){ 3, 4 }, 2);
	struct tcx_chain empty = { .revision = 1 };
	struct tcx_members members = {};

	EXPECT_UEQ(tcx_chain_anchor(&held, &members, "a", 0), 0);
	ASSERT_EQ(tcx_members_add(&members, "b", 0, 3), 0);
	EXPECT_UEQ(tcx_chain_anchor(&empty, &members, "a", 0), 0);
	tcx_members_free(&members);
}

static void members_added_after_a_lookup_are_found(void)
{
	struct tcx_members members = {};
	struct tcx_chain chain;
	__u32 ids[40], i;

	/* In falling order, so that every lookup sorts what was added. */
	for (i = 0; i < ARRAY_SIZE(ids); i++) {
		ids[i] = 1000 - i;
		ASSERT_EQ(tcx_members_add(&members, i % 2 ? "odd" : "even", i,
					  ids[i]), 0);
		chain = chain_of(&ids[i], 1);
		EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "a", 0), ids[i]);
	}
	chain = chain_of(ids, ARRAY_SIZE(ids));
	EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "even", 3), ids[1]);
	EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "odd", 2), ids[3]);
	EXPECT_UEQ(tcx_chain_anchor(&chain, &members, "p", 0), 0);
	EXPECT_UEQ(members.nr_upatches, 2);
	tcx_members_free(&members);
	EXPECT_UEQ(members.nr, 0);
	EXPECT_TRUE(!members.list && !members.upatches);
}

static void a_chain_holds_the_links_it_lists(void)
{
	struct tcx_chain chain = chain_of((__u32[]){ 5, 0, 9 }, 3);

	EXPECT_TRUE(tcx_chain_holds(&chain, 5));
	EXPECT_TRUE(tcx_chain_holds(&chain, 9));
	EXPECT_FALSE(tcx_chain_holds(&chain, 6));
	/* A program attached without a link is no link to find. */
	EXPECT_FALSE(tcx_chain_holds(&chain, 0));
	chain.count = 1;
	EXPECT_FALSE(tcx_chain_holds(&chain, 9));
}

static void a_chain_is_full_one_short_of_its_room(void)
{
	struct tcx_chain chain = { .count = TCX_CHAIN_FULL - 1 };

	EXPECT_FALSE(tcx_chain_full(&chain));
	chain.count = TCX_CHAIN_FULL;
	EXPECT_TRUE(tcx_chain_full(&chain));
	EXPECT_UEQ(TCX_CHAIN_FULL, 63);
}

static void a_link_without_a_device_is_gone(void)
{
	EXPECT_EQ(tcx_link_place(0, BPF_TCX_INGRESS, 7), LINK_GONE);
	EXPECT_EQ(tcx_link_place(0, BPF_TCX_EGRESS, 7), LINK_GONE);
}

static void only_a_full_chain_is_a_refusal(void)
{
	static const int others[] = {
		0, TCX_ERR_LINK_SCOPE, -ERANGE, -EACCES, -EPERM, -ENODEV,
		-EEXIST, -ESTALE, -ENOENT, -EINVAL, -ENOMEM,
		XDP_ERR_OCCUPIED, XDP_ERR_NO_NATIVE,
	};
	size_t i;

	EXPECT_TRUE(tcx_attach_refused(TCX_ERR_CHAIN_FULL));
	for (i = 0; i < ARRAY_SIZE(others); i++)
		EXPECT_FALSE(tcx_attach_refused(others[i]));
}

static void attach_errors_alias_neither_an_errno_nor_an_xdp_error(void)
{
	static const int xdp[] = {
		XDP_ERR_NO_NATIVE, XDP_ERR_NO_MULTIBUF, XDP_ERR_DRIVER_SETTINGS,
		XDP_ERR_OCCUPIED, XDP_ERR_LINK_SCOPE,
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(xdp); i++) {
		EXPECT_TRUE(xdp[i] > 0 && xdp[i] < TCX_ERR_CHAIN_FULL);
		EXPECT_FALSE(xdp_attach_refused(TCX_ERR_CHAIN_FULL));
	}
	EXPECT_EQ(tcx_attach_errno(TCX_ERR_CHAIN_FULL), -ERANGE);
	EXPECT_EQ(tcx_attach_errno(TCX_ERR_LINK_SCOPE), -EREMOTE);
	EXPECT_EQ(tcx_attach_errno(-ENODEV), -ENODEV);
	EXPECT_STREQ(tcx_attach_strerror(TCX_ERR_CHAIN_FULL),
		     "the chain of the device takes no more programs");
	EXPECT_STREQ(tcx_attach_strerror(TCX_ERR_LINK_SCOPE),
		     "the link is not on the device and direction it was made for");
	EXPECT_STREQ(tcx_attach_strerror(-ENODEV), strerror(ENODEV));
}

/* The upatch and program of each node in the order they run, as "a0 b1". */
static const char *run_order(const struct tcx_node *nodes, __u32 nr,
			     const struct tcx_rule *rules, __u32 nr_rules)
{
	static char text[64];
	__u32 order[8], i;
	size_t len = 0;
	int ret;

	if (nr > ARRAY_SIZE(order) || nr * 3 > sizeof(text))
		return "too many nodes";
	ret = tcx_order(nodes, nr, rules, nr_rules, order);
	if (ret)
		return ret == -ELOOP ? "no order" : "failed";
	for (i = 0; i < nr; i++) {
		const struct tcx_node *node = &nodes[order[i]];

		if (order[i] >= nr || node->program > 9 || node->upatch[1])
			return "not a node";
		text[len++] = node->upatch[0];
		text[len++] = (char)('0' + node->program);
		text[len++] = i + 1 < nr ? ' ' : '\0';
	}
	if (!nr)
		text[0] = '\0';
	return text;
}

static void nodes_without_a_rule_run_by_name_then_program(void)
{
	const struct tcx_node nodes[] = {
		{ "b", 1 }, { "a", 7 }, { "b", 0 }, { "a", 2 },
	};

	EXPECT_STREQ(run_order(nodes, ARRAY_SIZE(nodes), NULL, 0),
		     "a2 a7 b0 b1");
	EXPECT_STREQ(run_order(nodes, 0, NULL, 0), "");
}

static void a_rule_is_of_one_program_about_every_program_of_a_upatch(void)
{
	const struct tcx_node nodes[] = {
		{ "a", 0 }, { "a", 1 }, { "z", 0 }, { "z", 1 },
	};
	const struct tcx_rule before[] = { { { "z", 1 }, true, "a" } };
	const struct tcx_rule after[] = { { { "a", 0 }, false, "z" } };

	/* z0 is free and sorts before z1, which a0 and a1 wait for. */
	EXPECT_STREQ(run_order(nodes, ARRAY_SIZE(nodes), before, ARRAY_SIZE(before)),
		     "z0 z1 a0 a1");
	EXPECT_STREQ(run_order(nodes, ARRAY_SIZE(nodes), after, ARRAY_SIZE(after)),
		     "a1 z0 z1 a0");
}

static void two_programs_of_a_upatch_can_run_around_another(void)
{
	const struct tcx_node nodes[] = { { "a", 0 }, { "b", 0 }, { "b", 1 } };
	const struct tcx_rule rules[] = {
		{ { "b", 0 }, true, "a" },
		{ { "b", 1 }, false, "a" },
	};

	EXPECT_STREQ(run_order(nodes, ARRAY_SIZE(nodes), rules, ARRAY_SIZE(rules)),
		     "b0 a0 b1");
}

static void the_free_node_that_sorts_first_runs_next(void)
{
	const struct tcx_node nodes[] = { { "a", 0 }, { "b", 0 }, { "c", 0 } };
	const struct tcx_rule rules[] = { { { "c", 0 }, true, "a" } };

	/* a waits for c, so b runs first: a and b swap when c joins them. */
	EXPECT_STREQ(run_order(nodes, ARRAY_SIZE(nodes), rules, ARRAY_SIZE(rules)),
		     "b0 c0 a0");
	EXPECT_STREQ(run_order(nodes, 2, rules, ARRAY_SIZE(rules)), "a0 b0");
}

static void two_rules_about_one_pair_count_once(void)
{
	const struct tcx_node nodes[] = { { "a", 0 }, { "b", 0 } };
	const struct tcx_rule rules[] = {
		{ { "b", 0 }, true, "a" },
		{ { "a", 0 }, false, "b" },
		{ { "b", 0 }, true, "a" },
	};

	EXPECT_STREQ(run_order(nodes, ARRAY_SIZE(nodes), rules, ARRAY_SIZE(rules)),
		     "b0 a0");
}

static void a_rule_without_its_program_or_its_upatch_says_nothing(void)
{
	const struct tcx_node nodes[] = { { "a", 0 }, { "b", 0 } };
	const struct tcx_rule rules[] = {
		{ { "b", 3 }, true, "a" },
		{ { "a", 0 }, false, "c" },
		{ { "c", 0 }, true, "a" },
	};

	EXPECT_STREQ(run_order(nodes, ARRAY_SIZE(nodes), rules, ARRAY_SIZE(rules)),
		     "a0 b0");
}

static void rules_that_no_order_keeps_are_told(void)
{
	const struct tcx_node nodes[] = {
		{ "a", 0 }, { "b", 0 }, { "c", 0 }, { "d", 0 },
	};
	const struct tcx_rule two[] = {
		{ { "a", 0 }, true, "b" },
		{ { "b", 0 }, true, "a" },
	};
	const struct tcx_rule three[] = {
		{ { "a", 0 }, true, "b" },
		{ { "b", 0 }, true, "c" },
		{ { "a", 0 }, false, "c" },
	};

	EXPECT_STREQ(run_order(nodes, ARRAY_SIZE(nodes), two, ARRAY_SIZE(two)),
		     "no order");
	EXPECT_STREQ(run_order(nodes, ARRAY_SIZE(nodes), three, ARRAY_SIZE(three)),
		     "no order");
	/* Without c, the three rules bind a and b alone. */
	EXPECT_STREQ(run_order(nodes, 2, three, ARRAY_SIZE(three)), "a0 b0");
}

static void the_rules_of_each_direction_are_judged_apart(void)
{
	struct tcx_members members = {};

	EXPECT_EQ(tcx_members_order(&members), 0);
	ASSERT_EQ(tcx_members_add_program(&members, "a", 0, BPF_TCX_INGRESS), 0);
	ASSERT_EQ(tcx_members_add_program(&members, "b", 0, BPF_TCX_EGRESS), 0);
	ASSERT_EQ(tcx_members_add_rule(&members, "a", 0, true, "b"), 0);
	ASSERT_EQ(tcx_members_add_rule(&members, "b", 0, true, "a"), 0);
	EXPECT_EQ(tcx_members_order(&members), 0);

	ASSERT_EQ(tcx_members_add_program(&members, "b", 1, BPF_TCX_INGRESS), 0);
	EXPECT_EQ(tcx_members_order(&members), 0);
	ASSERT_EQ(tcx_members_add_rule(&members, "b", 1, true, "a"), 0);
	EXPECT_EQ(tcx_members_order(&members), -ELOOP);
	tcx_members_free(&members);
}

static const struct unit_case cases[] = {
	UNIT_CASE(a_kind_names_its_direction),
	UNIT_CASE(a_link_goes_before_the_first_that_sorts_after_it),
	UNIT_CASE(names_order_as_bytes_not_as_numbers),
	UNIT_CASE(a_link_of_no_upatch_is_passed_over),
	UNIT_CASE(an_empty_chain_or_table_takes_the_link_at_the_end),
	UNIT_CASE(members_added_after_a_lookup_are_found),
	UNIT_CASE(a_chain_holds_the_links_it_lists),
	UNIT_CASE(a_chain_is_full_one_short_of_its_room),
	UNIT_CASE(a_link_without_a_device_is_gone),
	UNIT_CASE(only_a_full_chain_is_a_refusal),
	UNIT_CASE(attach_errors_alias_neither_an_errno_nor_an_xdp_error),
	UNIT_CASE(nodes_without_a_rule_run_by_name_then_program),
	UNIT_CASE(a_rule_is_of_one_program_about_every_program_of_a_upatch),
	UNIT_CASE(two_programs_of_a_upatch_can_run_around_another),
	UNIT_CASE(the_free_node_that_sorts_first_runs_next),
	UNIT_CASE(two_rules_about_one_pair_count_once),
	UNIT_CASE(a_rule_without_its_program_or_its_upatch_says_nothing),
	UNIT_CASE(rules_that_no_order_keeps_are_told),
	UNIT_CASE(the_rules_of_each_direction_are_judged_apart),
	{}
};

UNIT_SUITE(tcx, cases);

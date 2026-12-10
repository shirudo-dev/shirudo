// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/upatch.h>

#include "tcx.h"
#include "unit.h"
#include "upatch.h"
#include "xdp.h"

/* Two tcx programs: tcx_in with three orders and tcx_out with one. */
#define ORDER_FIXTURE "fuzz/corpus/upatch/tcx-order"

static struct tcx_chain chain_of(const __u32 *link_ids, __u32 count)
{
	struct tcx_chain chain = { .count = count, .revision = 1 };

	memcpy(chain.link_ids, link_ids, count * sizeof(*link_ids));
	return chain;
}

static int add(struct tcx_members *members, const char *upatch, __u32 program,
	       __u32 link_id)
{
	const struct tcx_member link = {
		.link_id = link_id, .program = program, .upatch = upatch,
	};

	return tcx_members_add(members, &link);
}

static __u32 anchor(const struct tcx_chain *chain, struct tcx_members *members,
		    const char *upatch, __u32 program)
{
	__u32 id = UINT32_MAX;

	ASSERT_EQ(tcx_chain_anchor(chain, members, upatch, program, &id), 0);
	return id;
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

	ASSERT_EQ(add(&members, "b", 0, 11), 0);
	ASSERT_EQ(add(&members, "b", 2, 12), 0);
	ASSERT_EQ(add(&members, "d", 0, 13), 0);

	EXPECT_UEQ(anchor(&chain, &members, "a", 5), 11);
	EXPECT_UEQ(anchor(&chain, &members, "b", 1), 12);
	EXPECT_UEQ(anchor(&chain, &members, "c", 0), 13);
	EXPECT_UEQ(anchor(&chain, &members, "b", 3), 13);
	EXPECT_UEQ(anchor(&chain, &members, "e", 0), 0);
	tcx_members_free(&members);
}

static void names_order_as_bytes_not_as_numbers(void)
{
	struct tcx_chain chain = chain_of((__u32[]){ 7, 8 }, 2);
	struct tcx_members members = {};

	ASSERT_EQ(add(&members, "fw-10", 0, 7), 0);
	ASSERT_EQ(add(&members, "fw-9", 0, 8), 0);

	EXPECT_UEQ(anchor(&chain, &members, "fw-2", 0), 8);
	EXPECT_UEQ(anchor(&chain, &members, "fw", 0), 7);
	EXPECT_UEQ(anchor(&chain, &members, "fw-90", 0), 0);
	tcx_members_free(&members);
}

static void a_link_of_no_upatch_is_passed_over(void)
{
	struct tcx_chain chain = chain_of((__u32[]){ 40, 0, 41, 42 }, 4);
	struct tcx_members members = {};

	ASSERT_EQ(add(&members, "m", 0, 41), 0);

	EXPECT_UEQ(anchor(&chain, &members, "a", 0), 41);
	EXPECT_UEQ(anchor(&chain, &members, "z", 0), 0);
	tcx_members_free(&members);
}

static void an_empty_chain_or_table_takes_the_link_at_the_end(void)
{
	struct tcx_chain held = chain_of((__u32[]){ 3, 4 }, 2);
	struct tcx_chain empty = { .revision = 1 };
	struct tcx_members members = {};

	EXPECT_UEQ(anchor(&held, &members, "a", 0), 0);
	ASSERT_EQ(add(&members, "b", 0, 3), 0);
	EXPECT_UEQ(anchor(&empty, &members, "a", 0), 0);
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
		ASSERT_EQ(add(&members, i % 2 ? "odd" : "even", i, ids[i]), 0);
		chain = chain_of(&ids[i], 1);
		EXPECT_UEQ(anchor(&chain, &members, "a", 0), ids[i]);
	}
	chain = chain_of(ids, ARRAY_SIZE(ids));
	EXPECT_UEQ(anchor(&chain, &members, "even", 3), ids[1]);
	EXPECT_UEQ(anchor(&chain, &members, "odd", 2), ids[3]);
	EXPECT_UEQ(anchor(&chain, &members, "p", 0), 0);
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

static void a_rule_places_a_link_against_the_names(void)
{
	struct tcx_chain chain = chain_of((__u32[]){ 11, 12 }, 2);
	struct tcx_members members = {};

	ASSERT_EQ(add(&members, "a", 0, 11), 0);
	ASSERT_EQ(add(&members, "b", 0, 12), 0);
	EXPECT_UEQ(anchor(&chain, &members, "c", 0), 0);
	ASSERT_EQ(tcx_members_add_rule(&members, "c", 0, true, "b"), 0);
	EXPECT_UEQ(anchor(&chain, &members, "c", 0), 12);
	ASSERT_EQ(tcx_members_add_rule(&members, "b", 0, false, "z"), 0);
	EXPECT_UEQ(anchor(&chain, &members, "z", 0), 12);
	EXPECT_UEQ(anchor(&chain, &members, "y", 0), 0);
	tcx_members_free(&members);
}

static void rules_without_an_order_place_no_link(void)
{
	struct tcx_chain chain = chain_of((__u32[]){ 11 }, 1);
	struct tcx_members members = {};
	__u32 id = 7;

	ASSERT_EQ(add(&members, "a", 0, 11), 0);
	ASSERT_EQ(tcx_members_add_rule(&members, "a", 0, true, "b"), 0);
	ASSERT_EQ(tcx_members_add_rule(&members, "b", 0, true, "a"), 0);
	EXPECT_EQ(tcx_chain_anchor(&chain, &members, "b", 0, &id), -ELOOP);
	EXPECT_UEQ(id, 0);
	tcx_members_free(&members);
}

/* The ids of the links out of place, as "12 14", in the order of the chain. */
static const char *out_of_place(const struct tcx_chain *chain,
				struct tcx_members *members)
{
	const struct tcx_member *links[TCX_CHAIN_ROOM];
	static char text[TCX_CHAIN_ROOM * 4];
	__u32 nr = UINT32_MAX, i;
	size_t len = 0;

	if (tcx_chain_misplaced(chain, members, links, &nr))
		return "failed";
	text[0] = '\0';
	for (i = 0; i < nr; i++) {
		if (links[i]->link_id > 99)
			return "not a link of the case";
		if (i)
			text[len++] = ' ';
		text[len++] = (char)('0' + links[i]->link_id / 10);
		text[len++] = (char)('0' + links[i]->link_id % 10);
		text[len] = '\0';
	}
	return text;
}

static void a_chain_in_order_has_no_link_out_of_place(void)
{
	struct tcx_chain chain = chain_of((__u32[]){ 11, 50, 12, 13 }, 4);
	struct tcx_chain empty = { .revision = 1 };
	struct tcx_members members = {};

	EXPECT_STREQ(out_of_place(&chain, &members), "");
	ASSERT_EQ(add(&members, "a", 0, 11), 0);
	ASSERT_EQ(add(&members, "a", 1, 12), 0);
	ASSERT_EQ(add(&members, "b", 0, 13), 0);
	EXPECT_STREQ(out_of_place(&chain, &members), "");
	EXPECT_STREQ(out_of_place(&empty, &members), "");
	tcx_members_free(&members);
}

static void the_fewest_links_are_out_of_place(void)
{
	struct tcx_members members = {};
	struct tcx_chain chain;

	ASSERT_EQ(add(&members, "a", 0, 11), 0);
	ASSERT_EQ(add(&members, "b", 0, 12), 0);
	ASSERT_EQ(add(&members, "c", 0, 13), 0);
	ASSERT_EQ(add(&members, "d", 0, 14), 0);
	ASSERT_EQ(add(&members, "e", 0, 15), 0);

	chain = chain_of((__u32[]){ 12, 13, 14, 15, 11 }, 5);
	EXPECT_STREQ(out_of_place(&chain, &members), "11");
	chain = chain_of((__u32[]){ 15, 11, 12, 13, 14 }, 5);
	EXPECT_STREQ(out_of_place(&chain, &members), "15");
	chain = chain_of((__u32[]){ 11, 14, 12, 13, 15 }, 5);
	EXPECT_STREQ(out_of_place(&chain, &members), "14");
	/* Two of the five either way: the run kept is the one found first. */
	chain = chain_of((__u32[]){ 12, 11, 77, 14, 13, 15 }, 6);
	EXPECT_STREQ(out_of_place(&chain, &members), "11 13");
	chain = chain_of((__u32[]){ 15, 14, 13, 12, 11 }, 5);
	EXPECT_STREQ(out_of_place(&chain, &members), "14 13 12 11");
	tcx_members_free(&members);
}

static void a_rule_puts_links_out_of_place(void)
{
	struct tcx_chain chain = chain_of((__u32[]){ 11, 12, 13 }, 3);
	struct tcx_members members = {};

	ASSERT_EQ(add(&members, "a", 0, 11), 0);
	ASSERT_EQ(add(&members, "b", 0, 12), 0);
	ASSERT_EQ(add(&members, "c", 0, 13), 0);
	EXPECT_STREQ(out_of_place(&chain, &members), "");
	/* a waits for c, so b runs first: b c a. */
	ASSERT_EQ(tcx_members_add_rule(&members, "c", 0, true, "a"), 0);
	EXPECT_STREQ(out_of_place(&chain, &members), "11");
	ASSERT_EQ(tcx_members_add_rule(&members, "a", 0, true, "c"), 0);
	EXPECT_STREQ(out_of_place(&chain, &members), "failed");
	tcx_members_free(&members);
}

static void a_removed_link_is_no_upatchs(void)
{
	struct tcx_chain chain = chain_of((__u32[]){ 13, 11, 12 }, 3);
	struct tcx_members members = {};

	ASSERT_EQ(add(&members, "a", 0, 11), 0);
	ASSERT_EQ(add(&members, "b", 0, 12), 0);
	ASSERT_EQ(add(&members, "c", 0, 13), 0);
	EXPECT_STREQ(out_of_place(&chain, &members), "13");
	tcx_members_remove(&members, 13);
	tcx_members_remove(&members, 99);
	EXPECT_UEQ(members.nr, 2);
	EXPECT_STREQ(out_of_place(&chain, &members), "");
	EXPECT_UEQ(anchor(&chain, &members, "c", 0), 0);
	EXPECT_UEQ(anchor(&chain, &members, "a", 1), 12);
	tcx_members_free(&members);
}

#define MOVED	5u

static void chain_remove(struct tcx_chain *chain, __u32 link_id)
{
	__u32 i, kept = 0;

	for (i = 0; i < chain->count; i++) {
		if (chain->link_ids[i] != link_id)
			chain->link_ids[kept++] = chain->link_ids[i];
	}
	chain->count = kept;
}

static void chain_insert(struct tcx_chain *chain, __u32 link_id, __u32 before)
{
	__u32 at = chain->count, i;

	for (i = 0; before && i < chain->count; i++) {
		if (chain->link_ids[i] == before) {
			at = i;
			break;
		}
	}
	memmove(&chain->link_ids[at + 1], &chain->link_ids[at],
		(chain->count - at) * sizeof(chain->link_ids[0]));
	chain->link_ids[at] = link_id;
	chain->count++;
}

/* Moves one link out of place as the commands do, until none is. */
static __u32 moves_until_in_order(struct tcx_chain *chain,
				  struct tcx_members *members)
{
	const struct tcx_member *links[TCX_CHAIN_ROOM];
	__u32 moves, nr = 0;

	for (moves = 0; moves <= MOVED; moves++) {
		struct tcx_member link;
		__u32 before;

		ASSERT_EQ(tcx_chain_misplaced(chain, members, links, &nr), 0);
		if (!nr)
			break;
		link = *links[0];
		tcx_members_remove(members, link.link_id);
		chain_remove(chain, link.link_id);
		ASSERT_EQ(tcx_chain_anchor(chain, members, link.upatch,
					   link.program, &before), 0);
		chain_insert(chain, link.link_id, before);
		ASSERT_EQ(tcx_members_add(members, &link), 0);
	}
	return moves;
}

/* Every order of five links, as the digits of n in base five. */
static bool chain_of_order(__u32 n, struct tcx_chain *chain)
{
	bool seen[MOVED] = {};
	__u32 i;

	*chain = (struct tcx_chain){ .count = MOVED, .revision = 1 };
	for (i = 0; i < MOVED; i++, n /= MOVED) {
		if (seen[n % MOVED])
			return false;
		seen[n % MOVED] = true;
		chain->link_ids[i] = 11 + n % MOVED;
	}
	return true;
}

static void moving_the_links_out_of_place_puts_a_chain_in_order(void)
{
	/* e runs before b, and a after d: c d a e b. */
	static const __u32 want[] = { 13, 14, 11, 15, 12 };
	static const char *const names[] = { "a", "b", "c", "d", "e" };
	const struct tcx_member *links[TCX_CHAIN_ROOM];
	__u32 n, i, chains = 0;

	for (n = 0; n < MOVED * MOVED * MOVED * MOVED * MOVED; n++) {
		struct tcx_members members = {};
		struct tcx_chain chain;
		__u32 nr = 0;

		if (!chain_of_order(n, &chain))
			continue;
		chains++;
		for (i = 0; i < MOVED; i++)
			ASSERT_EQ(add(&members, names[i], 0, 11 + i), 0);
		ASSERT_EQ(tcx_members_add_rule(&members, "e", 0, true, "b"), 0);
		ASSERT_EQ(tcx_members_add_rule(&members, "a", 0, false, "d"), 0);
		ASSERT_EQ(tcx_chain_misplaced(&chain, &members, links, &nr), 0);
		EXPECT_UEQ(moves_until_in_order(&chain, &members), nr);
		ASSERT_UEQ(chain.count, MOVED);
		EXPECT_MEMEQ(chain.link_ids, want, sizeof(want));
		tcx_members_free(&members);
	}
	EXPECT_UEQ(chains, 120);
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

/*
 * Tables of one ingress program each, for the upatches a, b, c and so
 * on. rules names what each signs as pairs of letters: "ab" is a before
 * b, and "Ab" a after b.
 */
#define CYCLE_TABLES	6

struct cycle_tables {
	struct tcx_members		members[CYCLE_TABLES];
	const struct tcx_members	*tables[CYCLE_TABLES];
	bool				apart[CYCLE_TABLES][CYCLE_TABLES];
	bool				in_cycle[CYCLE_TABLES];
	__u32				n;
};

static void cycle_tables_init(struct cycle_tables *t, __u32 n, const char *rules)
{
	char name[2] = {}, other[2] = {};
	__u32 i, of;

	*t = (struct cycle_tables){ .n = n };
	for (i = 0; i < n; i++) {
		name[0] = (char)('a' + i);
		ASSERT_EQ(tcx_members_add_program(&t->members[i], name, 0,
						  BPF_TCX_INGRESS), 0);
		t->tables[i] = &t->members[i];
	}
	for (; rules[0]; rules += 2) {
		bool before = rules[0] >= 'a';

		of = (__u32)(rules[0] - (before ? 'a' : 'A'));
		name[0] = (char)('a' + of);
		other[0] = rules[1];
		ASSERT_EQ(tcx_members_add_rule(&t->members[of], name, 0, before,
					       other), 0);
	}
}

static void cycle_tables_free(struct cycle_tables *t)
{
	__u32 i;

	for (i = 0; i < t->n; i++)
		tcx_members_free(&t->members[i]);
}

static void set_apart(struct cycle_tables *t, char a, char b)
{
	t->apart[a - 'a'][b - 'a'] = true;
	t->apart[b - 'a'][a - 'a'] = true;
}

static bool not_apart(__u32 a, __u32 b, void *ctx)
{
	const struct cycle_tables *t = ctx;

	return !t->apart[a][b];
}

/* The letters of the tables a cycle was found in, "none" or the error. */
static const char *cycle_in(struct cycle_tables *t)
{
	static char found[CYCLE_TABLES + 1];
	__u32 i, nr = 0;
	int ret;

	ret = tcx_members_cycle(t->tables, t->n, not_apart, t, t->in_cycle);
	if (!ret)
		return "none";
	if (ret != -ELOOP)
		return ret == -E2BIG ? "too many" : "failed";
	for (i = 0; i < t->n; i++) {
		if (t->in_cycle[i])
			found[nr++] = (char)('a' + i);
	}
	found[nr] = '\0';
	return found;
}

static void tables_without_rules_or_without_a_cycle_have_none(void)
{
	struct cycle_tables t;

	cycle_tables_init(&t, 0, "");
	EXPECT_STREQ(cycle_in(&t), "none");
	cycle_tables_free(&t);

	cycle_tables_init(&t, 4, "abbccdDa");
	EXPECT_STREQ(cycle_in(&t), "none");
	cycle_tables_free(&t);
}

static void a_cycle_names_the_tables_it_needs_and_no_other(void)
{
	struct cycle_tables t;

	cycle_tables_init(&t, 2, "abba");
	EXPECT_STREQ(cycle_in(&t), "ab");
	cycle_tables_free(&t);

	cycle_tables_init(&t, 5, "aebccddb");
	EXPECT_STREQ(cycle_in(&t), "bcd");
	cycle_tables_free(&t);
}

static void tables_that_are_never_loaded_together_form_no_cycle(void)
{
	struct cycle_tables t;

	cycle_tables_init(&t, 2, "abba");
	set_apart(&t, 'a', 'b');
	EXPECT_STREQ(cycle_in(&t), "none");
	cycle_tables_free(&t);

	cycle_tables_init(&t, 3, "abbcca");
	set_apart(&t, 'a', 'c');
	EXPECT_STREQ(cycle_in(&t), "none");
	cycle_tables_free(&t);
}

/* e and f each run before the other and are apart, which hides no cycle of others. */
static void a_cycle_is_found_past_tables_that_are_apart(void)
{
	struct cycle_tables t;

	cycle_tables_init(&t, 6, "effeabbdDa");
	set_apart(&t, 'e', 'f');
	EXPECT_STREQ(cycle_in(&t), "none");
	cycle_tables_free(&t);

	cycle_tables_init(&t, 6, "effeabbdda");
	set_apart(&t, 'e', 'f');
	EXPECT_STREQ(cycle_in(&t), "abd");
	cycle_tables_free(&t);

	cycle_tables_init(&t, 3, "bccb");
	set_apart(&t, 'a', 'b');
	EXPECT_STREQ(cycle_in(&t), "bc");
	cycle_tables_free(&t);
}

/*
 * Two programs of one upatch can run around another upatch. Around two
 * that are never loaded together, they can run in either order.
 */
static void two_programs_run_around_tables_that_are_apart(void)
{
	struct tcx_members around = {}, b = {}, c = {};
	const struct tcx_members *tables[] = { &around, &b, &c };
	struct cycle_tables t = { .n = ARRAY_SIZE(tables) };

	ASSERT_EQ(tcx_members_add_program(&around, "a", 0, BPF_TCX_INGRESS), 0);
	ASSERT_EQ(tcx_members_add_program(&around, "a", 1, BPF_TCX_INGRESS), 0);
	ASSERT_EQ(tcx_members_add_rule(&around, "a", 0, true, "b"), 0);
	ASSERT_EQ(tcx_members_add_rule(&around, "a", 1, false, "b"), 0);
	ASSERT_EQ(tcx_members_add_rule(&around, "a", 1, true, "c"), 0);
	ASSERT_EQ(tcx_members_add_rule(&around, "a", 0, false, "c"), 0);
	ASSERT_EQ(tcx_members_add_program(&b, "b", 0, BPF_TCX_INGRESS), 0);
	ASSERT_EQ(tcx_members_add_program(&c, "c", 0, BPF_TCX_INGRESS), 0);

	EXPECT_EQ(tcx_members_cycle(tables, t.n, not_apart, &t, t.in_cycle),
		  -ELOOP);
	EXPECT_TRUE(t.in_cycle[0] && t.in_cycle[1] && t.in_cycle[2]);
	set_apart(&t, 'b', 'c');
	EXPECT_EQ(tcx_members_cycle(tables, t.n, not_apart, &t, t.in_cycle), 0);

	tcx_members_free(&around);
	tcx_members_free(&b);
	tcx_members_free(&c);
}

static void a_copied_table_orders_as_its_source(void)
{
	struct tcx_members from = {}, copy = {};

	ASSERT_EQ(tcx_members_add_program(&from, "a", 0, BPF_TCX_INGRESS), 0);
	ASSERT_EQ(tcx_members_add_program(&from, "b", 3, BPF_TCX_EGRESS), 0);
	ASSERT_EQ(tcx_members_add_rule(&from, "b", 3, false, "c"), 0);
	ASSERT_EQ(tcx_members_add_all(&copy, &from), 0);
	tcx_members_free(&from);

	ASSERT_UEQ(copy.nr_programs, 2);
	EXPECT_STREQ(copy.programs[0].node.upatch, "a");
	EXPECT_EQ(copy.programs[0].type, BPF_TCX_INGRESS);
	EXPECT_STREQ(copy.programs[1].node.upatch, "b");
	EXPECT_UEQ(copy.programs[1].node.program, 3);
	EXPECT_EQ(copy.programs[1].type, BPF_TCX_EGRESS);
	ASSERT_UEQ(copy.nr_rules, 1);
	EXPECT_STREQ(copy.rules[0].of.upatch, "b");
	EXPECT_UEQ(copy.rules[0].of.program, 3);
	EXPECT_FALSE(copy.rules[0].before);
	EXPECT_STREQ(copy.rules[0].other, "c");
	tcx_members_free(&copy);
}

static void rule_is(const struct tcx_rule *rule, __u32 program, bool before,
		    const char *other)
{
	EXPECT_STREQ(rule->of.upatch, "tcx-order");
	EXPECT_UEQ(rule->of.program, program);
	EXPECT_EQ(rule->before, before);
	EXPECT_STREQ(rule->other, other);
}

static void the_tcx_programs_and_orders_of_a_upatch_join_the_members(void)
{
	struct tcx_members members = {};
	struct prog_spec *specs;
	const void *attach;
	struct upatch u;
	__u32 attach_len;
	int fd;

	/* make -C testing runs from testing/, and by hand from the top of the tree. */
	fd = open(ORDER_FIXTURE, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		fd = open("testing/" ORDER_FIXTURE, O_RDONLY | O_CLOEXEC);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(upatch_open_fd(fd, &u), 0);
	close(fd);
	attach = upatch_signed_attach(&u, &attach_len);
	ASSERT_TRUE(attach);
	ASSERT_EQ(prog_specs_parse(attach, attach_len, u.hdr.nr_maps,
				   u.hdr.nr_progs, &specs), 0);

	ASSERT_EQ(tcx_members_add_upatch(&members, "tcx-order", &u, specs), 0);
	ASSERT_UEQ(members.nr_programs, 2);
	EXPECT_STREQ(members.programs[0].node.upatch, "tcx-order");
	EXPECT_UEQ(members.programs[0].node.program, 0);
	EXPECT_EQ(members.programs[0].type, BPF_TCX_INGRESS);
	EXPECT_UEQ(members.programs[1].node.program, 1);
	EXPECT_EQ(members.programs[1].type, BPF_TCX_EGRESS);
	ASSERT_UEQ(members.nr_rules, 4);
	rule_is(&members.rules[0], 0, false, "a.b-c_d");
	rule_is(&members.rules[1], 0, false, "decap");
	rule_is(&members.rules[2], 0, true, "observe");
	rule_is(&members.rules[3], 1, true, "decap");
	EXPECT_EQ(tcx_members_order(&members), 0);

	tcx_members_free(&members);
	prog_specs_free(specs, u.hdr.nr_progs);
	upatch_close(&u);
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
	UNIT_CASE(a_rule_places_a_link_against_the_names),
	UNIT_CASE(rules_without_an_order_place_no_link),
	UNIT_CASE(a_chain_in_order_has_no_link_out_of_place),
	UNIT_CASE(the_fewest_links_are_out_of_place),
	UNIT_CASE(a_rule_puts_links_out_of_place),
	UNIT_CASE(a_removed_link_is_no_upatchs),
	UNIT_CASE(moving_the_links_out_of_place_puts_a_chain_in_order),
	UNIT_CASE(nodes_without_a_rule_run_by_name_then_program),
	UNIT_CASE(a_rule_is_of_one_program_about_every_program_of_a_upatch),
	UNIT_CASE(two_programs_of_a_upatch_can_run_around_another),
	UNIT_CASE(the_free_node_that_sorts_first_runs_next),
	UNIT_CASE(two_rules_about_one_pair_count_once),
	UNIT_CASE(a_rule_without_its_program_or_its_upatch_says_nothing),
	UNIT_CASE(rules_that_no_order_keeps_are_told),
	UNIT_CASE(the_rules_of_each_direction_are_judged_apart),
	UNIT_CASE(the_tcx_programs_and_orders_of_a_upatch_join_the_members),
	UNIT_CASE(tables_without_rules_or_without_a_cycle_have_none),
	UNIT_CASE(a_cycle_names_the_tables_it_needs_and_no_other),
	UNIT_CASE(tables_that_are_never_loaded_together_form_no_cycle),
	UNIT_CASE(a_cycle_is_found_past_tables_that_are_apart),
	UNIT_CASE(two_programs_run_around_tables_that_are_apart),
	UNIT_CASE(a_copied_table_orders_as_its_source),
	{}
};

UNIT_SUITE(tcx, cases);

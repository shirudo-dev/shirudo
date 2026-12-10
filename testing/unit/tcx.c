// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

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
	{}
};

UNIT_SUITE(tcx, cases);

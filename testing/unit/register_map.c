// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <string.h>

#include <shirudo/string.h>

#include "register_map.h"
#include "unit.h"

static struct register_state extended(__u8 before, __u8 after)
{
	struct register_state state = { .bound = 1 };

	memset(state.prev, before, sizeof(state.prev));
	memset(state.value, after, sizeof(state.value));
	return state;
}

static void expect_settled(struct register_state *state, __u8 replayed,
			   bool changes, __u8 prev, __u8 value)
{
	struct register_state want = extended(prev, value);
	__u8 replay[32];

	memset(replay, replayed, sizeof(replay));
	EXPECT_EQ(register_settle(state, replay), changes);
	EXPECT_MEMEQ(state, &want, sizeof(want));
}

static void an_event_never_logged_is_taken_back(void)
{
	struct register_state state = extended(1, 2);

	expect_settled(&state, 1, true, 1, 1);
}

static void a_logged_event_stays_when_only_its_mark_is_missing(void)
{
	struct register_state state = extended(1, 2);

	expect_settled(&state, 2, true, 2, 2);
}

/* Taking it back would hide that root cut the log's last record. */
static void a_completed_event_is_never_taken_back(void)
{
	struct register_state state = extended(2, 2);

	expect_settled(&state, 1, false, 2, 2);
}

static void a_log_of_neither_value_changes_nothing(void)
{
	struct register_state state = extended(1, 2);

	expect_settled(&state, 3, false, 1, 2);
}

static void no_target_has_its_register_in_a_map_before_init(void)
{
	EXPECT_FALSE(register_in_map());
}

static const struct unit_case cases[] = {
	UNIT_CASE(an_event_never_logged_is_taken_back),
	UNIT_CASE(a_logged_event_stays_when_only_its_mark_is_missing),
	UNIT_CASE(a_completed_event_is_never_taken_back),
	UNIT_CASE(a_log_of_neither_value_changes_nothing),
	UNIT_CASE(no_target_has_its_register_in_a_map_before_init),
	{}
};

UNIT_SUITE(register_map, cases);

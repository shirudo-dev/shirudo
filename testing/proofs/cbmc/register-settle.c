// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * register_settle() of util/register_map.c for every register and every
 * replayed value: it takes back an event exactly when the log ends at the
 * value before an event not marked as logged, it never invents a value,
 * and it is settled after one call.
 */

#include "proof.h"
#include "../../../util/register_map.c"

static bool same(const __u8 a[32], const __u8 b[32])
{
	return !memcmp(a, b, 32);
}

void harness(void)
{
	struct register_state state, was;
	__u8 replay[32];
	bool changed;

	was = state;
	changed = register_settle(&state, replay);
	__CPROVER_assert(same(state.value, was.value) ||
			 (same(state.value, was.prev) &&
			  same(replay, was.prev)),
			 "a value taken back is the one the log ends at");
	__CPROVER_assert(!same(was.prev, was.value) || !changed,
			 "an event marked as logged is never taken back");
	__CPROVER_assert(!changed || same(state.prev, state.value),
			 "a change leaves no event pending");
	__CPROVER_assert(changed || (same(state.prev, was.prev) &&
				     same(state.value, was.value)),
			 "no change is reported as none");
	__CPROVER_assert((!same(replay, was.value) &&
			  !same(replay, was.prev)) ||
			 same(state.value, replay),
			 "a log at either value leaves the register at it");
	__CPROVER_assert(same(state.epoch, was.epoch) &&
			 same(state.config_value, was.config_value) &&
			 state.boot_count == was.boot_count &&
			 state.keepalive_seq == was.keepalive_seq &&
			 state.bound == was.bound,
			 "nothing else changes");
	__CPROVER_assert(!register_settle(&state, replay),
			 "settled after one call");
}

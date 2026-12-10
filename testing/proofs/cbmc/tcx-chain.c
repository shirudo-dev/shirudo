// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The links chain_settle() of util/tcx.c leaves at their place among LEN
 * links of a chain in any order: a run in order, and no run in order is
 * longer. The place chain_next_settled() gives one more link keeps that
 * run in order.
 */

#include "proof.h"
#include "../../../util/malloc.c"
#include "../../../util/tcx.c"

/* The LEN links and the one to place take each place of the order once. */
static void any_ranks(struct chain_order *o)
{
	__u32 i, j;

	o->nr = LEN;
	for (i = 0; i <= LEN; i++) {
		__u32 rank;

		__CPROVER_assume(rank <= LEN);
		for (j = 0; j < i; j++)
			__CPROVER_assume(o->rank[j] != rank);
		o->rank[i] = rank;
	}
}

static __u32 settled_in_order(const struct chain_order *o)
{
	__u32 nr = 0, last = 0, i;

	for (i = 0; i < LEN; i++) {
		if (!o->settled[i])
			continue;
		__CPROVER_assert(!nr || o->rank[i] > last,
				 "the links left at their place are in order");
		last = o->rank[i];
		nr++;
	}
	return nr;
}

/* Any links of the chain: their number, or 0 for links out of order. */
static __u32 any_run(const struct chain_order *o)
{
	__u32 nr = 0, last = 0, i;

	for (i = 0; i < LEN; i++) {
		bool picked;

		if (!picked)
			continue;
		if (nr && o->rank[i] < last)
			return 0;
		last = o->rank[i];
		nr++;
	}
	return nr;
}

void harness(void)
{
	struct chain_order o;
	__u32 settled, next, i;

	any_ranks(&o);
	chain_settle(&o);
	settled = settled_in_order(&o);
	__CPROVER_assert(any_run(&o) <= settled,
			 "no links in order are more than those left at their place");

	next = chain_next_settled(&o);
	__CPROVER_assert(next == LEN || (next < LEN && o.settled[next]),
			 "the link goes before a link left at its place, or to the end");
	for (i = 0; i < LEN; i++) {
		if (!o.settled[i])
			continue;
		__CPROVER_assert(i < next ? o.rank[i] < o.rank[LEN] :
					    o.rank[i] > o.rank[LEN],
				 "the link goes between the links it runs between");
	}
}

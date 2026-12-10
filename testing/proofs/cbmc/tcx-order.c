// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The order tcx_order() of util/tcx.c gives LEN programs of the upatches
 * a, b and c under rules of any content: every program once, each rule
 * kept, and at each place the first by name and index of the programs
 * free to run there; and no order only where none keeps the rules.
 */

#include "proof.h"
#include "../../../util/malloc.c"
#include "../../../util/tcx.c"

/* Four programs under three rules take CBMC more than a quarter of an hour. */
#if LEN > 3
#define RULES	2
#else
#define RULES	3
#endif

static void any_name(char name[2])
{
	char c;

	__CPROVER_assume(c >= 'a' && c <= 'c');
	name[0] = c;
	name[1] = '\0';
}

static bool is_node(const struct tcx_node *a, const struct tcx_node *b)
{
	return a->upatch[0] == b->upatch[0] && a->program == b->program;
}

/* Whether a rule says that node a runs before node b. */
static bool runs_first(const struct tcx_node *nodes,
		       const struct tcx_rule *rules, __u32 a, __u32 b)
{
	__u32 i;

	if (a == b)
		return false;
	for (i = 0; i < RULES; i++) {
		const struct tcx_rule *r = &rules[i];

		if (r->before && is_node(&r->of, &nodes[a]) &&
		    r->other[0] == nodes[b].upatch[0])
			return true;
		if (!r->before && is_node(&r->of, &nodes[b]) &&
		    r->other[0] == nodes[a].upatch[0])
			return true;
	}
	return false;
}

static bool sorts_first(const struct tcx_node *a, const struct tcx_node *b)
{
	return a->upatch[0] < b->upatch[0] ||
	       (a->upatch[0] == b->upatch[0] && a->program < b->program);
}

/* Whether the nodes run in this order against a rule. */
static bool breaks_a_rule(const struct tcx_node *nodes,
			  const struct tcx_rule *rules, const __u32 *order)
{
	__u32 i, j;

	for (i = 0; i < LEN; i++) {
		for (j = i + 1; j < LEN; j++) {
			if (runs_first(nodes, rules, order[j], order[i]))
				return true;
		}
	}
	return false;
}

/* Any order of the nodes. */
static void any_order(__u32 *order)
{
	__u32 i, j;

	for (i = 0; i < LEN; i++) {
		__u32 node;

		__CPROVER_assume(node < LEN);
		for (j = 0; j < i; j++)
			__CPROVER_assume(order[j] != node);
		order[i] = node;
	}
}

/* Each place has the first of the nodes that wait for no node from there on. */
static void first_free_runs(const struct tcx_node *nodes,
			    const struct tcx_rule *rules, const __u32 *order)
{
	__u32 i, j, k;

	for (i = 0; i < LEN; i++) {
		for (j = i + 1; j < LEN; j++) {
			bool waits = false;

			if (!sorts_first(&nodes[order[j]], &nodes[order[i]]))
				continue;
			for (k = i; k < LEN; k++)
				waits |= runs_first(nodes, rules, order[k],
						    order[j]);
			__CPROVER_assert(waits,
					 "the first by name and index of the nodes free to run");
		}
	}
}

void harness(void)
{
	char node_names[LEN][2], rule_of[RULES][2], rule_other[RULES][2];
	__u32 order[LEN], other[LEN], i, j;
	struct tcx_rule rules[RULES];
	struct tcx_node nodes[LEN];
	int ret;

	for (i = 0; i < LEN; i++) {
		__u32 program;

		__CPROVER_assume(program < 2);
		any_name(node_names[i]);
		nodes[i] = (struct tcx_node){ node_names[i], program };
		/* A chain holds a program once. */
		for (j = 0; j < i; j++)
			__CPROVER_assume(!is_node(&nodes[i], &nodes[j]));
	}
	for (i = 0; i < RULES; i++) {
		__u32 program;
		bool before;

		__CPROVER_assume(program < 2);
		any_name(rule_of[i]);
		any_name(rule_other[i]);
		rules[i] = (struct tcx_rule){
			{ rule_of[i], program }, before, rule_other[i],
		};
	}
	ret = tcx_order(nodes, LEN, rules, RULES, order);
	if (ret) {
		__CPROVER_assert(ret == -ELOOP, "an order, or none");
		any_order(other);
		__CPROVER_assert(breaks_a_rule(nodes, rules, other),
				 "no order where none keeps the rules");
		return;
	}
	for (i = 0; i < LEN; i++) {
		__CPROVER_assert(order[i] < LEN, "a node at each place");
		for (j = 0; j < i; j++)
			__CPROVER_assert(order[j] != order[i], "each node once");
	}
	__CPROVER_assert(!breaks_a_rule(nodes, rules, order), "every rule kept");
	first_free_runs(nodes, rules, order);
}

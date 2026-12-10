// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The tcx chain of a device and direction: what it holds, and where the
 * link of a upatch's program goes in it.
 */

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <bpf/bpf.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "malloc.h"
#include "tcx.h"
#include "xdp.h"

#define TCX_ATTACH_TRIES	4u

enum bpf_attach_type tcx_attach_type(__u32 kind)
{
	return kind == UPATCH_ATTACH_TCX_EGRESS ? BPF_TCX_EGRESS :
						  BPF_TCX_INGRESS;
}

int tcx_chain_read(__u32 ifindex, enum bpf_attach_type type,
		   struct tcx_chain *out)
{
	LIBBPF_OPTS(bpf_prog_query_opts, opts);
	/* The kernel fills in no link id without room for the program ids. */
	__u32 prog_ids[TCX_CHAIN_ROOM];

	*out = (struct tcx_chain){};
	opts.prog_ids = prog_ids;
	opts.link_ids = out->link_ids;
	opts.count = TCX_CHAIN_ROOM;
	if (bpf_prog_query_opts((int)ifindex, type, &opts))
		return -errno;
	out->count = min(opts.count, TCX_CHAIN_ROOM);
	out->revision = opts.revision;
	return 0;
}

bool tcx_chain_holds(const struct tcx_chain *chain, __u32 link_id)
{
	__u32 i;

	if (!link_id)
		return false;
	for (i = 0; i < chain->count; i++) {
		if (chain->link_ids[i] == link_id)
			return true;
	}
	return false;
}

bool tcx_chain_full(const struct tcx_chain *chain)
{
	return chain->count >= TCX_CHAIN_FULL;
}

static const char *members_name(struct tcx_members *members,
				const char *upatch)
{
	char **grown;
	__u32 i;

	for (i = 0; i < members->nr_upatches; i++) {
		if (!strcmp(members->upatches[i], upatch))
			return members->upatches[i];
	}
	if (members->nr_upatches == UINT32_MAX)
		return NULL;
	grown = xreallocarray(members->upatches, members->nr_upatches,
			      members->nr_upatches + 1, sizeof(*grown));
	if (!grown)
		return NULL;
	members->upatches = grown;
	grown[members->nr_upatches] = xstrdup(upatch);
	if (!grown[members->nr_upatches])
		return NULL;
	return grown[members->nr_upatches++];
}

int tcx_members_add(struct tcx_members *members, const char *upatch,
		    __u32 program, __u32 link_id)
{
	const char *name = members_name(members, upatch);

	if (!name)
		return -ENOMEM;
	if (members->nr == members->room) {
		__u32 room = members->room ? members->room * 2 : 16;
		struct tcx_member *grown;

		if (members->room > UINT32_MAX / 2)
			return -EOVERFLOW;
		grown = xreallocarray(members->list, members->room, room,
				      sizeof(*grown));
		if (!grown)
			return -ENOMEM;
		members->list = grown;
		members->room = room;
	}
	members->list[members->nr++] = (struct tcx_member){
		.link_id = link_id, .program = program, .upatch = name,
	};
	members->sorted = false;
	return 0;
}

int tcx_members_add_program(struct tcx_members *members, const char *upatch,
			    __u32 program, enum bpf_attach_type type)
{
	const char *name = members_name(members, upatch);
	struct tcx_program *grown;

	if (!name)
		return -ENOMEM;
	if (members->nr_programs == UINT32_MAX)
		return -EOVERFLOW;
	grown = xreallocarray(members->programs, members->nr_programs,
			      members->nr_programs + 1, sizeof(*grown));
	if (!grown)
		return -ENOMEM;
	members->programs = grown;
	grown[members->nr_programs++] = (struct tcx_program){
		.node = { .upatch = name, .program = program }, .type = type,
	};
	return 0;
}

int tcx_members_add_rule(struct tcx_members *members, const char *upatch,
			 __u32 program, bool before, const char *other)
{
	const char *name = members_name(members, upatch);
	const char *other_name = members_name(members, other);
	struct tcx_rule *grown;

	if (!name || !other_name)
		return -ENOMEM;
	if (members->nr_rules == UINT32_MAX)
		return -EOVERFLOW;
	grown = xreallocarray(members->rules, members->nr_rules,
			      members->nr_rules + 1, sizeof(*grown));
	if (!grown)
		return -ENOMEM;
	members->rules = grown;
	grown[members->nr_rules++] = (struct tcx_rule){
		.of = { .upatch = name, .program = program },
		.before = before, .other = other_name,
	};
	return 0;
}

void tcx_members_free(struct tcx_members *members)
{
	__u32 i;

	for (i = 0; i < members->nr_upatches; i++)
		xstrfree(members->upatches[i]);
	xfree(members->upatches,
	      size_mul(members->nr_upatches, sizeof(*members->upatches)));
	xfree(members->list, size_mul(members->room, sizeof(*members->list)));
	xfree(members->programs,
	      size_mul(members->nr_programs, sizeof(*members->programs)));
	xfree(members->rules,
	      size_mul(members->nr_rules, sizeof(*members->rules)));
	*members = (struct tcx_members){};
}

static int node_compare(const struct tcx_node *a, const struct tcx_node *b)
{
	int order = strcmp(a->upatch, b->upatch);

	if (order)
		return order;
	if (a->program != b->program)
		return a->program < b->program ? -1 : 1;
	return 0;
}

/* The pairs a rule puts in order: first[a * nr + b] for a that runs before b. */
static void rule_pairs(const struct tcx_node *nodes, __u32 nr,
		       const struct tcx_rule *rule, bool *first)
{
	__u32 of, other;

	for (of = 0; of < nr; of++) {
		if (node_compare(&nodes[of], &rule->of))
			continue;
		for (other = 0; other < nr; other++) {
			if (other == of ||
			    strcmp(nodes[other].upatch, rule->other))
				continue;
			if (rule->before)
				first[(size_t)of * nr + other] = true;
			else
				first[(size_t)other * nr + of] = true;
		}
	}
}

/* The node to run next: the first by name and program that waits for none. */
static __u32 next_node(const struct tcx_node *nodes, __u32 nr,
		       const __u32 *waits, const bool *placed)
{
	__u32 pick = nr, i;

	for (i = 0; i < nr; i++) {
		if (placed[i] || waits[i])
			continue;
		if (pick == nr || node_compare(&nodes[i], &nodes[pick]) < 0)
			pick = i;
	}
	return pick;
}

/* waits[b] counts the nodes not placed yet that run before b. */
static int order_nodes(const struct tcx_node *nodes, __u32 nr,
		       const bool *first, __u32 *waits, bool *placed,
		       __u32 *order)
{
	__u32 a, b, i;

	for (a = 0; a < nr; a++) {
		for (b = 0; b < nr; b++)
			waits[b] += first[(size_t)a * nr + b];
	}
	for (i = 0; i < nr; i++) {
		a = next_node(nodes, nr, waits, placed);
		if (a == nr)
			return -ELOOP;
		order[i] = a;
		placed[a] = true;
		for (b = 0; b < nr; b++)
			waits[b] -= first[(size_t)a * nr + b];
	}
	return 0;
}

int tcx_order(const struct tcx_node *nodes, __u32 nr,
	      const struct tcx_rule *rules, __u32 nr_rules, __u32 *order)
{
	bool *first, *placed;
	__u32 *waits, i;
	int ret = -ENOMEM;

	if (!nr)
		return 0;
	first = xcalloc(nr, size_mul(nr, sizeof(*first)));
	placed = xcalloc(nr, sizeof(*placed));
	waits = xcalloc(nr, sizeof(*waits));
	if (first && placed && waits) {
		for (i = 0; i < nr_rules; i++)
			rule_pairs(nodes, nr, &rules[i], first);
		ret = order_nodes(nodes, nr, first, waits, placed, order);
	}
	xfree(waits, size_mul(nr, sizeof(*waits)));
	xfree(placed, size_mul(nr, sizeof(*placed)));
	xfree(first, size_mul(nr, size_mul(nr, sizeof(*first))));
	return ret;
}

static int direction_order(const struct tcx_members *members,
			   enum bpf_attach_type type)
{
	struct tcx_node *nodes;
	__u32 *order, nr = 0, i;
	int ret = -ENOMEM;

	nodes = xcalloc(members->nr_programs, sizeof(*nodes));
	order = xcalloc(members->nr_programs, sizeof(*order));
	if (nodes && order) {
		for (i = 0; i < members->nr_programs; i++) {
			if (members->programs[i].type == type)
				nodes[nr++] = members->programs[i].node;
		}
		ret = tcx_order(nodes, nr, members->rules, members->nr_rules,
				order);
	}
	xfree(order, size_mul(members->nr_programs, sizeof(*order)));
	xfree(nodes, size_mul(members->nr_programs, sizeof(*nodes)));
	return ret;
}

int tcx_members_order(const struct tcx_members *members)
{
	int ret;

	if (!members->nr_programs)
		return 0;
	ret = direction_order(members, BPF_TCX_INGRESS);
	if (!ret)
		ret = direction_order(members, BPF_TCX_EGRESS);
	return ret;
}

static int member_compare(const void *a, const void *b)
{
	const struct tcx_member *x = a, *y = b;

	if (x->link_id != y->link_id)
		return x->link_id < y->link_id ? -1 : 1;
	return 0;
}

static const struct tcx_member *members_find(struct tcx_members *members,
					     __u32 link_id)
{
	struct tcx_member key = { .link_id = link_id };

	if (!link_id || !members->nr)
		return NULL;
	if (!members->sorted) {
		qsort(members->list, members->nr, sizeof(key), member_compare);
		members->sorted = true;
	}
	return bsearch(&key, members->list, members->nr, sizeof(key),
		       member_compare);
}

static bool runs_before(const char *upatch, __u32 program,
			const struct tcx_member *other)
{
	int order = strcmp(upatch, other->upatch);

	return order < 0 || (!order && program < other->program);
}

__u32 tcx_chain_anchor(const struct tcx_chain *chain,
		       struct tcx_members *members, const char *upatch,
		       __u32 program)
{
	__u32 i;

	for (i = 0; i < chain->count; i++) {
		const struct tcx_member *other;

		other = members_find(members, chain->link_ids[i]);
		if (other && runs_before(upatch, program, other))
			return chain->link_ids[i];
	}
	return 0;
}

int tcx_link_attach(int prog_fd, __u32 ifindex, enum bpf_attach_type type,
		    struct tcx_members *members, const char *upatch,
		    __u32 program, int *link_fd)
{
	struct tcx_chain chain;
	__u32 tries;
	int fd, ret;

	for (tries = 0; tries < TCX_ATTACH_TRIES; tries++) {
		LIBBPF_OPTS(bpf_link_create_opts, opts);

		ret = tcx_chain_read(ifindex, type, &chain);
		if (ret)
			return ret;
		opts.tcx.relative_id = tcx_chain_anchor(&chain, members, upatch,
							program);
		opts.tcx.expected_revision = chain.revision;
		if (opts.tcx.relative_id)
			opts.flags = BPF_F_BEFORE | BPF_F_LINK;
		fd = bpf_link_create(prog_fd, (int)ifindex, type, &opts);
		if (fd >= 0) {
			*link_fd = fd;
			return 0;
		}
		/*
		 * ESTALE is a chain that changed since it was read, ENOENT a
		 * link to go before that is gone since.
		 */
		if (fd != -ESTALE && fd != -ENOENT)
			return fd == -ERANGE ? TCX_ERR_CHAIN_FULL : fd;
	}
	return -EBUSY;
}

int tcx_link_place(__u32 ifindex, enum bpf_attach_type type, __u32 link_id)
{
	struct tcx_chain chain;
	int ret;

	if (!ifindex)
		return LINK_GONE;
	ret = tcx_chain_read(ifindex, type, &chain);
	if (ret == -ENODEV)
		return LINK_AWAY;
	if (ret)
		return ret;
	return tcx_chain_holds(&chain, link_id) ? LINK_HERE : LINK_AWAY;
}

bool tcx_attach_refused(int err)
{
	return err == TCX_ERR_CHAIN_FULL;
}

const char *tcx_attach_strerror(int err)
{
	switch (err) {
	case TCX_ERR_CHAIN_FULL:
		return "the chain of the device takes no more programs";
	case TCX_ERR_LINK_SCOPE:
		return "the link is not on the device and direction it was made for";
	default:
		return strerror(-err);
	}
}

int tcx_attach_errno(int err)
{
	switch (err) {
	case TCX_ERR_CHAIN_FULL:
		return -ERANGE;
	case TCX_ERR_LINK_SCOPE:
		return -EREMOTE;
	default:
		return err;
	}
}

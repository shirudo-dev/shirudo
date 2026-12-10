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
#include <time.h>

#include <bpf/bpf.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "malloc.h"
#include "tcx.h"
#include "upatch.h"
#include "xdp.h"

#define TCX_ATTACH_TRIES	4u
/* Two seconds for the kernel to release a link whose pin is gone. */
#define TCX_RELEASE_TRIES	2000u
#define TCX_RELEASE_PAUSE_NS	1000000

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

int tcx_members_add(struct tcx_members *members, const struct tcx_member *link)
{
	const char *name = members_name(members, link->upatch);

	if (!name)
		return -ENOMEM;
	if (members->nr == members->room) {
		struct tcx_member *grown;
		__u32 room = 16;

		if (members->room && check_mul_overflow(members->room, 2, &room))
			return -EOVERFLOW;
		grown = xreallocarray(members->list, members->room, room,
				      sizeof(*grown));
		if (!grown)
			return -ENOMEM;
		members->list = grown;
		members->room = room;
	}
	members->list[members->nr] = *link;
	members->list[members->nr++].upatch = name;
	members->sorted = false;
	return 0;
}

void tcx_members_remove(struct tcx_members *members, __u32 link_id)
{
	__u32 i;

	for (i = 0; i < members->nr; i++) {
		if (members->list[i].link_id != link_id)
			continue;
		members->list[i] = members->list[--members->nr];
		members->sorted = false;
		return;
	}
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

int tcx_members_add_upatch(struct tcx_members *members, const char *name,
			   const struct upatch *u, const struct prog_spec *specs)
{
	struct upatch_attach_order_view order;
	int ret = 0;
	__u32 i;

	for (i = 0; i < u->hdr.nr_progs && !ret; i++) {
		if (!kind_is_tcx(specs[i].kind))
			continue;
		ret = tcx_members_add_program(members, name, i,
					      tcx_attach_type(specs[i].kind));
	}
	for (i = 0; !ret && !upatch_attach_order_view(u, i, &order); i++)
		ret = tcx_members_add_rule(members, name, order.program,
					   order.before, order.upatch);
	return ret;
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

int tcx_members_add_all(struct tcx_members *members,
			const struct tcx_members *from)
{
	int ret = 0;
	__u32 i;

	for (i = 0; !ret && i < from->nr_programs; i++)
		ret = tcx_members_add_program(members,
					      from->programs[i].node.upatch,
					      from->programs[i].node.program,
					      from->programs[i].type);
	for (i = 0; !ret && i < from->nr_rules; i++)
		ret = tcx_members_add_rule(members, from->rules[i].of.upatch,
					   from->rules[i].of.program,
					   from->rules[i].before,
					   from->rules[i].other);
	return ret;
}

struct cycle_search {
	const struct tcx_members *const	*tables;
	__u32				n;
	bool				(*together)(__u32 a, __u32 b, void *ctx);
	void				*ctx;
	bool				*chosen;
	__u32				checks;
};

/* tcx_members_order() of the tables chosen and, unless NULL, of the open ones. */
static int search_order(const struct cycle_search *s, const bool *open)
{
	struct tcx_members all = {};
	int ret = 0;
	__u32 i;

	for (i = 0; !ret && i < s->n; i++) {
		if (s->chosen[i] || (open && open[i]))
			ret = tcx_members_add_all(&all, s->tables[i]);
	}
	if (!ret)
		ret = tcx_members_order(&all);
	tcx_members_free(&all);
	return ret;
}

static bool open_all_together(const struct cycle_search *s, const bool *open)
{
	__u32 a, b;

	for (a = 0; a < s->n; a++) {
		for (b = a + 1; open[a] && b < s->n; b++) {
			if (open[b] && !s->together(a, b, s->ctx))
				return false;
		}
	}
	return true;
}

static __u32 first_open(const struct cycle_search *s, const bool *open)
{
	__u32 i;

	for (i = 0; i < s->n && !open[i]; i++)
		;
	return i;
}

static int search_cycle(struct cycle_search *s, bool *open);

/* The search with v chosen, among the open tables that can be loaded with it. */
static int search_cycle_with(struct cycle_search *s, const bool *open, __u32 v)
{
	bool *with = xcalloc(s->n, sizeof(*with));
	__u32 i;
	int ret;

	if (!with)
		return -ENOMEM;
	for (i = 0; i < s->n; i++)
		with[i] = open[i] && i != v && s->together(v, i, s->ctx);
	s->chosen[v] = true;
	ret = search_cycle(s, with);
	xfree(with, size_mul(s->n, sizeof(*with)));
	return ret;
}

/*
 * Looks for a cycle among the chosen tables and any of the open ones that
 * can be loaded together: each open table can be loaded with each chosen
 * one. Rules that hold for a set hold for every part of it, so a set
 * without a cycle is not taken apart. One with a cycle whose open tables
 * do not all go together is: into the sets with its first open table,
 * and those without.
 */
static int search_cycle(struct cycle_search *s, bool *open)
{
	__u32 v, i;
	int ret;

	for (;;) {
		if (s->checks == TCX_CYCLE_CHECKS)
			return -E2BIG;
		s->checks++;
		ret = search_order(s, open);
		if (ret != -ELOOP)
			return ret;
		if (open_all_together(s, open))
			break;
		v = first_open(s, open);
		ret = search_cycle_with(s, open, v);
		if (ret)
			return ret;
		s->chosen[v] = false;
		open[v] = false;
	}
	for (i = 0; i < s->n; i++)
		s->chosen[i] = s->chosen[i] || open[i];
	return -ELOOP;
}

/* Leaves out of the chosen tables each one the cycle does not need. */
static int cycle_shrink(const struct cycle_search *s)
{
	__u32 i;
	int ret;

	for (i = 0; i < s->n; i++) {
		if (!s->chosen[i])
			continue;
		s->chosen[i] = false;
		ret = search_order(s, NULL);
		if (ret == -ELOOP)
			continue;
		if (ret)
			return ret;
		s->chosen[i] = true;
	}
	return -ELOOP;
}

int tcx_members_cycle(const struct tcx_members *const *tables, __u32 n,
		      bool (*together)(__u32 a, __u32 b, void *ctx), void *ctx,
		      bool *in_cycle)
{
	struct cycle_search s = {
		.tables = tables, .n = n, .together = together, .ctx = ctx,
		.chosen = in_cycle,
	};
	bool *open;
	__u32 i;
	int ret;

	open = xcalloc(n, sizeof(*open));
	if (!open)
		return -ENOMEM;
	for (i = 0; i < n; i++) {
		in_cycle[i] = false;
		open[i] = true;
	}
	ret = search_cycle(&s, open);
	xfree(open, size_mul(n, sizeof(*open)));
	return ret == -ELOOP ? cycle_shrink(&s) : ret;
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

/* The links of members in a chain, as the chain has them. */
struct chain_order {
	const struct tcx_member	*links[TCX_CHAIN_ROOM];
	__u32			nr;
	/* The program of each link, and behind them one to place. */
	struct tcx_node		nodes[TCX_CHAIN_ROOM + 1];
	/* The place the order gives each node. */
	__u32			rank[TCX_CHAIN_ROOM + 1];
	/* The links of a longest run that is in order already. */
	bool			settled[TCX_CHAIN_ROOM];
};

static void chain_links(const struct tcx_chain *chain,
			struct tcx_members *members, struct chain_order *o)
{
	__u32 count = min(chain->count, TCX_CHAIN_ROOM), i;

	o->nr = 0;
	for (i = 0; i < count; i++) {
		const struct tcx_member *link;

		link = members_find(members, chain->link_ids[i]);
		if (!link)
			continue;
		o->links[o->nr] = link;
		o->nodes[o->nr++] = (struct tcx_node){
			.upatch = link->upatch, .program = link->program,
		};
	}
}

static int chain_ranks(const struct tcx_members *members,
		       struct chain_order *o, __u32 nr)
{
	__u32 order[TCX_CHAIN_ROOM + 1], i;
	int ret;

	ret = tcx_order(o->nodes, nr, members->rules, members->nr_rules, order);
	if (ret)
		return ret;
	for (i = 0; i < nr; i++)
		o->rank[order[i]] = i;
	return 0;
}

/* Against a longest run in order, the fewest links are out of place. */
static void chain_settle(struct chain_order *o)
{
	__u32 len[TCX_CHAIN_ROOM], prev[TCX_CHAIN_ROOM], last = 0, i, j;

	for (i = 0; i < o->nr; i++) {
		len[i] = 1;
		prev[i] = o->nr;
		o->settled[i] = false;
		for (j = 0; j < i; j++) {
			if (o->rank[j] < o->rank[i] && len[j] >= len[i]) {
				len[i] = len[j] + 1;
				prev[i] = j;
			}
		}
		if (len[i] > len[last])
			last = i;
	}
	for (i = last; i < o->nr; i = prev[i])
		o->settled[i] = true;
}

/*
 * The first link of the run that the order puts after the node to place,
 * or nr: the run stays in order with the node before that link.
 */
static __u32 chain_next_settled(const struct chain_order *o)
{
	__u32 i;

	for (i = 0; i < o->nr; i++) {
		if (o->settled[i] && o->rank[i] > o->rank[o->nr])
			break;
	}
	return i;
}

int tcx_chain_anchor(const struct tcx_chain *chain, struct tcx_members *members,
		     const char *upatch, __u32 program, __u32 *anchor)
{
	struct chain_order o;
	__u32 next;
	int ret;

	*anchor = 0;
	chain_links(chain, members, &o);
	o.nodes[o.nr] = (struct tcx_node){ .upatch = upatch, .program = program };
	ret = chain_ranks(members, &o, o.nr + 1);
	if (ret)
		return ret;
	chain_settle(&o);
	next = chain_next_settled(&o);
	if (next < o.nr)
		*anchor = o.links[next]->link_id;
	return 0;
}

int tcx_chain_misplaced(const struct tcx_chain *chain,
			struct tcx_members *members,
			const struct tcx_member *out[TCX_CHAIN_ROOM], __u32 *nr)
{
	struct chain_order o;
	__u32 i;
	int ret;

	*nr = 0;
	chain_links(chain, members, &o);
	ret = chain_ranks(members, &o, o.nr);
	if (ret)
		return ret;
	chain_settle(&o);
	for (i = 0; i < o.nr; i++) {
		if (!o.settled[i])
			out[(*nr)++] = o.links[i];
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
		ret = tcx_chain_anchor(&chain, members, upatch, program,
				       &opts.tcx.relative_id);
		if (ret)
			return ret;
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

static int chain_id_compare(const void *a, const void *b)
{
	const struct tcx_chain_id *x = a, *y = b;

	if (x->ifindex != y->ifindex)
		return x->ifindex < y->ifindex ? -1 : 1;
	if (x->type != y->type)
		return x->type < y->type ? -1 : 1;
	return 0;
}

int tcx_members_chains(const struct tcx_members *members,
		       struct tcx_chain_ids *out)
{
	__u32 i;

	*out = (struct tcx_chain_ids){};
	if (!members->nr)
		return 0;
	out->list = xcalloc(members->nr, sizeof(*out->list));
	if (!out->list)
		return -ENOMEM;
	out->room = members->nr;
	for (i = 0; i < out->room; i++) {
		out->list[i] = (struct tcx_chain_id){
			.ifindex = members->list[i].ifindex,
			.type = members->list[i].type,
		};
	}
	qsort(out->list, out->room, sizeof(*out->list), chain_id_compare);
	for (i = 0; i < out->room; i++) {
		if (!out->nr ||
		    chain_id_compare(&out->list[out->nr - 1], &out->list[i]))
			out->list[out->nr++] = out->list[i];
	}
	return 0;
}

void tcx_chain_ids_free(struct tcx_chain_ids *ids)
{
	xfree(ids->list, size_mul(ids->room, sizeof(*ids->list)));
	*ids = (struct tcx_chain_ids){};
}

static int chain_misplaced(const struct tcx_chain_id *id,
			   struct tcx_members *members,
			   int (*cb)(const struct tcx_member *link, void *ctx),
			   void *ctx)
{
	const struct tcx_member *misplaced[TCX_CHAIN_ROOM];
	struct tcx_chain chain;
	__u32 nr, i;
	int ret;

	ret = tcx_chain_read(id->ifindex, id->type, &chain);
	if (ret)
		return ret == -ENODEV ? 0 : ret;
	ret = tcx_chain_misplaced(&chain, members, misplaced, &nr);
	for (i = 0; !ret && i < nr; i++)
		ret = cb(misplaced[i], ctx);
	return ret;
}

int tcx_members_misplaced(struct tcx_members *members,
			  int (*cb)(const struct tcx_member *link, void *ctx),
			  void *ctx)
{
	struct tcx_chain_ids ids;
	__u32 i;
	int ret;

	ret = tcx_members_chains(members, &ids);
	for (i = 0; !ret && i < ids.nr; i++)
		ret = chain_misplaced(&ids.list[i], members, cb, ctx);
	tcx_chain_ids_free(&ids);
	return ret;
}

int tcx_link_released(__u32 ifindex, enum bpf_attach_type type, __u32 link_id)
{
	const struct timespec pause = { .tv_nsec = TCX_RELEASE_PAUSE_NS };
	struct tcx_chain chain;
	__u32 tries;
	int ret;

	for (tries = 0; tries < TCX_RELEASE_TRIES; tries++) {
		ret = tcx_chain_read(ifindex, type, &chain);
		if (ret)
			return ret;
		if (!tcx_chain_holds(&chain, link_id))
			return 0;
		nanosleep(&pause, NULL);
	}
	return -ETIMEDOUT;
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

/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The tcx chain of a device and direction: what it holds, and where the
 * link of a upatch's program goes in it.
 */

#ifndef SHIRUDO_TCX_H
#define SHIRUDO_TCX_H

#include <stdbool.h>

#include <linux/bpf.h>
#include <linux/types.h>

/* The kernel's BPF_MPROG_MAX: no chain holds more entries. */
#define TCX_CHAIN_ROOM	64u
/* The programs after which the kernel refuses another, one less. */
#define TCX_CHAIN_FULL	(TCX_CHAIN_ROOM - 1)

/*
 * What shirudo makes of a failed tcx attach. Positive like enum
 * xdp_attach_err and apart from its values, so that one int carries either.
 */
enum tcx_attach_err {
	/* The chain of the device and direction takes no more programs. */
	TCX_ERR_CHAIN_FULL = 32,
	/* The kernel made the link for another device or direction. */
	TCX_ERR_LINK_SCOPE,
};

struct prog_spec;
struct upatch;

struct tcx_chain {
	/* In the order the programs run, 0 for one attached without a link. */
	__u32	link_ids[TCX_CHAIN_ROOM];
	__u32	count;
	__u64	revision;
};

/* A tcx link of a loaded upatch. */
struct tcx_member {
	__u32			link_id;
	/* An index into the upatch's programs. */
	__u32			program;
	/* The n of its pin link_<n>. */
	__u32			pin;
	/* The device it reports, which may be one of another namespace. */
	__u32			ifindex;
	enum bpf_attach_type	type;
	const char		*upatch;
};

/* A tcx program of a upatch, by its index among the upatch's programs. */
struct tcx_node {
	const char	*upatch;
	__u32		program;
};

/* What a program signed: it runs before the tcx programs of other, or after. */
struct tcx_rule {
	struct tcx_node	of;
	bool		before;
	const char	*other;
};

/* A tcx program of a loaded upatch, on a device or not. */
struct tcx_program {
	struct tcx_node		node;
	enum bpf_attach_type	type;
};

struct tcx_members {
	struct tcx_member	*list;
	__u32			nr;
	__u32			room;
	bool			sorted;
	struct tcx_program	*programs;
	__u32			nr_programs;
	struct tcx_rule		*rules;
	__u32			nr_rules;
	/* Each name once, which the members, programs and rules point at. */
	char			**upatches;
	__u32			nr_upatches;
};

/* The direction a tcx attach kind names, as the kernel's attach type. */
enum bpf_attach_type tcx_attach_type(__u32 kind);

/*
 * The chain of the device and direction in this network namespace: 0,
 * -ENODEV when no device here has the index, or another negative errno.
 */
int tcx_chain_read(__u32 ifindex, enum bpf_attach_type type,
		   struct tcx_chain *out);
bool tcx_chain_holds(const struct tcx_chain *chain, __u32 link_id);
bool tcx_chain_full(const struct tcx_chain *chain);

/* Adds a copy of link, with a copy of its upatch name. */
int tcx_members_add(struct tcx_members *members, const struct tcx_member *link);
void tcx_members_remove(struct tcx_members *members, __u32 link_id);
int tcx_members_add_program(struct tcx_members *members, const char *upatch,
			    __u32 program, enum bpf_attach_type type);
int tcx_members_add_rule(struct tcx_members *members, const char *upatch,
			 __u32 program, bool before, const char *other);
/*
 * Adds the tcx programs of the open upatch u under name, with what each
 * signed about its order; specs are the program specs of u. 0 or a
 * negative errno.
 */
int tcx_members_add_upatch(struct tcx_members *members, const char *name,
			   const struct upatch *u, const struct prog_spec *specs);
void tcx_members_free(struct tcx_members *members);

/*
 * The order the nodes run in: order[i] is the index of the node that runs
 * i-th. A node runs before every node of a upatch a rule says it runs
 * before, and after every node of one it runs after. Of the nodes the
 * rules leave free to run next, the first by upatch name and then by
 * program index does, so the order depends on nothing but the nodes and
 * the rules. A rule about a upatch without a node says nothing. 0, -ELOOP
 * when no order keeps every rule, or -ENOMEM.
 */
int tcx_order(const struct tcx_node *nodes, __u32 nr,
	      const struct tcx_rule *rules, __u32 nr_rules, __u32 *order);

/*
 * Whether the rules of members can hold in every chain: 0, -ELOOP when
 * the programs of one direction have no order that keeps them all, or
 * -ENOMEM. A plan can put any of them on one device, so every program
 * counts, wherever it is attached.
 */
int tcx_members_order(const struct tcx_members *members);

/* Adds the programs and rules of from, with copies of their names. */
int tcx_members_add_all(struct tcx_members *members,
			const struct tcx_members *from);

/* The orders of at most this many sets are checked in the search of a cycle. */
#define TCX_CYCLE_CHECKS	4096u

/*
 * Whether some of the n tables that can be loaded together hold rules
 * that form a cycle. together() says of two tables, by their indexes,
 * whether one node can load both, and a set counts when it says so of
 * each pair in it. 0 for no such set, -ELOOP with in_cycle[i] set for
 * the tables of one that has a cycle and loses it with any table left
 * out, -E2BIG when the search takes more than TCX_CYCLE_CHECKS, or
 * -ENOMEM.
 */
int tcx_members_cycle(const struct tcx_members *const *tables, __u32 n,
		      bool (*together)(__u32 a, __u32 b, void *ctx), void *ctx,
		      bool *in_cycle);

/*
 * Where the link of a upatch's program goes in a chain: in *anchor the id
 * of the link it is created before, or 0 for the end. The links of
 * members in the chain and the new one run in the order tcx_order()
 * gives their programs under the rules of members, whatever programs
 * the upatches have elsewhere. Of the links in the
 * chain, a longest run that is in that order already stays, and the new
 * link goes before the first of that run that the order puts after it,
 * so the run grows by it. A link that members does not hold is no
 * upatch's and is passed over. 0, or what tcx_order() returns.
 */
int tcx_chain_anchor(const struct tcx_chain *chain, struct tcx_members *members,
		     const char *upatch, __u32 program, __u32 *anchor);

/*
 * The links of members in a chain that are not at the place the order
 * gives them: those outside a longest run that is in order already, in
 * out as the chain has them, their number in *nr. Created again one by
 * one at tcx_chain_anchor(), they leave the chain in order. The entries
 * point into members until it next changes. 0, or what tcx_order()
 * returns.
 */
int tcx_chain_misplaced(const struct tcx_chain *chain,
			struct tcx_members *members,
			const struct tcx_member *out[TCX_CHAIN_ROOM], __u32 *nr);

/*
 * Creates the link of prog_fd on the device and direction, at its place
 * among the links of members: 0 with the link in *link_fd, a negative
 * errno, -ENODEV for a device that is gone, or TCX_ERR_CHAIN_FULL. The
 * kernel takes the link only into the chain that was read, by its
 * revision, and a chain that changed in between is read again: -EBUSY
 * for one that changed at every try.
 */
int tcx_link_attach(int prog_fd, __u32 ifindex, enum bpf_attach_type type,
		    struct tcx_members *members, const char *upatch,
		    __u32 program, int *link_fd);

/* A chain: a device and a direction. */
struct tcx_chain_id {
	__u32			ifindex;
	enum bpf_attach_type	type;
};

struct tcx_chain_ids {
	struct tcx_chain_id	*list;
	__u32			nr;
	__u32			room;
};

/* The chains the links of members report, each once: 0 or -ENOMEM. */
int tcx_members_chains(const struct tcx_members *members,
		       struct tcx_chain_ids *out);
void tcx_chain_ids_free(struct tcx_chain_ids *ids);

/*
 * Calls cb for each link of members that tcx_chain_misplaced() finds in
 * the chains of this network namespace, until one returns non-zero, which
 * is returned. cb must leave members as they are. 0, or a negative errno
 * from reading a chain or from tcx_order().
 */
int tcx_members_misplaced(struct tcx_members *members,
			  int (*cb)(const struct tcx_member *link, void *ctx),
			  void *ctx);

/*
 * Waits until the chain no longer holds a link whose last reference is
 * gone, which the kernel takes out of it some time later, and not before
 * then takes its program into the chain again: 0, -ETIMEDOUT, or what
 * tcx_chain_read() returns.
 */
int tcx_link_released(__u32 ifindex, enum bpf_attach_type type, __u32 link_id);

/*
 * Where the device is that a tcx link reports with ifindex: an enum
 * link_place, or a negative errno when the chain cannot be read. A link
 * follows its device into another network namespace and reports the
 * index the device has there, which another device may have here. The
 * chain says whether the link is on a device of this namespace: it holds
 * the link, or the link is not here.
 */
int tcx_link_place(__u32 ifindex, enum bpf_attach_type type, __u32 link_id);

/*
 * Whether err is the kernel's answer about this device and direction: a
 * chain that is full. A link whose on_refusal is "skip" is left out for
 * that alone.
 */
bool tcx_attach_refused(int err);

/* err is an enum tcx_attach_err or a negative errno. */
const char *tcx_attach_strerror(int err);

/* The negative errno a report carries for err. */
int tcx_attach_errno(int err);

#endif /* SHIRUDO_TCX_H */

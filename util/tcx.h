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

struct tcx_chain {
	/* In the order the programs run, 0 for one attached without a link. */
	__u32	link_ids[TCX_CHAIN_ROOM];
	__u32	count;
	__u64	revision;
};

/* A tcx link of a loaded upatch. */
struct tcx_member {
	__u32		link_id;
	/* An index into the upatch's programs. */
	__u32		program;
	const char	*upatch;
};

struct tcx_members {
	struct tcx_member	*list;
	__u32			nr;
	__u32			room;
	bool			sorted;
	/* Each name once, which the members point at. */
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

int tcx_members_add(struct tcx_members *members, const char *upatch,
		    __u32 program, __u32 link_id);
void tcx_members_free(struct tcx_members *members);

/*
 * Where the link of a upatch's program goes in a chain: the id of the
 * link it is created before, or 0 for the end. The programs of loaded
 * upatches run in the order of the upatch names, then of the program
 * indexes, so the link goes before the first one of the chain that sorts
 * after it. A link that members does not hold is no upatch's and is
 * passed over.
 */
__u32 tcx_chain_anchor(const struct tcx_chain *chain,
		       struct tcx_members *members, const char *upatch,
		       __u32 program);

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

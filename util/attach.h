/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The attach script of a upatch: run for the plan it returns, which says
 * which program goes on which device.
 */

#ifndef SHIRUDO_ATTACH_H
#define SHIRUDO_ATTACH_H

#include <stdbool.h>
#include <stddef.h>

#include <linux/types.h>

#define ATTACH_LINKS_MAX	65536u

/* Why the script runs, which it reads as input.reason. */
enum attach_reason {
	ATTACH_REASON_LOAD,
	ATTACH_REASON_BOOT,
	ATTACH_REASON_EVENT,
};

struct attach_source {
	const char	*name;
	const char	*text;
	size_t		len;
};

struct attach_program {
	const char	*name;
	const char	*section;
	/* Whether a link of the plan may put the program on a device. */
	bool		device;
};

struct attach_script {
	/* Loaded into one state in this order. */
	const struct attach_source	*sources;
	__u32				nr_sources;
	/* The global function that returns the plan. */
	const char			*entrypoint;
	const struct attach_program	*programs;
	__u32				nr_programs;
};

struct attach_link {
	/* An index into the script's programs. */
	__u32	program;
	__u32	ifindex;
	/* on_refusal is "skip": a link the kernel refuses is left out. */
	bool	skip_refused;
};

/* The links by program, then by device, each at most once. */
struct attach_plan {
	struct attach_link	*links;
	__u32			nr_links;
};

/*
 * Runs the script and checks the plan it returns against the script's
 * programs. -EINVAL, after a message, for a script that fails, by an
 * error, its instruction budget, its memory limit or its deadline, and
 * for a plan the check refuses: there is then no plan, which is not a
 * plan without links. -ENOMEM when the state cannot be made. Free a plan
 * with attach_plan_free().
 */
int attach_script_plan(const struct attach_script *script,
		       enum attach_reason reason, struct attach_plan *plan);
void attach_plan_free(struct attach_plan *plan);

#endif /* SHIRUDO_ATTACH_H */

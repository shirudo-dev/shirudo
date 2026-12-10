// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The orders of an ATTACH_SCRIPT section, for sections of any bytes with
 * one source and PROGRAMS programs of one byte each, ORDERS orders and
 * LEN bytes behind them: util/upatch.c keeps one only with each order of
 * a program of the section, to run before or after a upatch whose name a
 * upatch can have, the orders ascending by program and then by name and
 * the names end to end, each with its NUL, from where the section names
 * end to where the section does. upatch_attach_orders_fit() then takes
 * the orders of tcx programs alone, against other upatches, and reads no
 * spec past the ones it is given, which can be fewer than the programs
 * of the section.
 */

#include "proof.h"
#include "../../../util/upatch.c"

#define PROGRAMS	2
#define ORDERS		2
#define SOURCE		sizeof(struct upatch_attach_script)
#define PROGRAM(i)	(SOURCE + sizeof(struct upatch_attach_source) + \
			 (i) * sizeof(struct upatch_attach_program))
#define ORDER(i)	(PROGRAM(PROGRAMS) + \
			 (i) * sizeof(struct upatch_attach_order))
#define ENTRIES_END	ORDER(ORDERS)
#define NAMES		(ENTRIES_END + 1 + PROGRAMS)
#define SIZE		(NAMES + LEN)

/* The source and the section names are a byte each, so the names start at NAMES. */
static void one_byte_each(const __u8 *bp)
{
	__u32 i;

	__CPROVER_assume(get_le32(bp + 16) == 1 &&
			 get_le32(bp + 20) == PROGRAMS &&
			 get_le32(bp + 24) == ORDERS);
	__CPROVER_assume(get_le32(bp + SOURCE + 68) == 1);
	for (i = 0; i < PROGRAMS; i++)
		__CPROVER_assume(get_le32(bp + PROGRAM(i) + 68) == 1);
}

/* What upatch_name_valid() takes, of a name no longer than the section. */
static bool upatch_named(const char *name)
{
	__u32 i;

	if (!name[0] || name[0] == '.')
		return false;
	for (i = 0; i < LEN && name[i]; i++) {
		char c = name[i];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '.' || c == '_' ||
		      c == '-'))
			return false;
	}
	return true;
}

static void orders_fit(const struct upatch *u)
{
	struct upatch_attach_order_view order;
	const struct prog_spec *specs;
	char own[UPATCH_NAME_MAX + 1];
	__u32 nr_specs, i;

	__CPROVER_assume(nr_specs <= PROGRAMS);
	specs = any_input(nr_specs * sizeof(*specs), PROGRAMS * sizeof(*specs));
	upatch_header_name(u, own);
	if (!upatch_attach_orders_fit(u, specs, nr_specs))
		return;
	for (i = 0; i < ORDERS; i++) {
		const struct prog_spec *spec;

		__CPROVER_assert(!upatch_attach_order_view(u, i, &order),
				 "viewed");
		__CPROVER_assert(order.program < nr_specs,
				 "an order of a program that has a spec");
		spec = &specs[order.program];
		__CPROVER_assert(spec->role == UPATCH_PROG_ROLE_ATTACH &&
				 (spec->kind == UPATCH_ATTACH_TCX_INGRESS ||
				  spec->kind == UPATCH_ATTACH_TCX_EGRESS),
				 "an order of a tcx program");
		__CPROVER_assert(strcmp(order.upatch, own),
				 "against another upatch");
	}
}

void harness(void)
{
	struct upatch_attach_script_view script;
	struct upatch_attach_order_view order, past;
	const char *prev_name = NULL;
	__u8 *bp = any_bytes(SIZE);
	const __u8 *next = bp + NAMES;
	struct upatch u = {};
	__u32 prev_program;
	char own[2];
	__u32 i;

	one_byte_each(bp);
	u.map = bp;
	u.map_size = SIZE;
	/* A name of its own, which an order can then have too. */
	u.hdr.name[0] = own[0];
	u.hdr.name[1] = own[1];
	if (!parse_attach_script(&u, bp, SIZE)) {
		__CPROVER_assert(!u.attach_script && !u.nr_attach_orders &&
				 upatch_attach_order_view(&u, 0, &order) ==
				 -ENOENT && !order.upatch,
				 "nothing kept of a refused section");
		return;
	}
	__CPROVER_assert(!upatch_attach_script_view(&u, &script) &&
			 script.nr_orders == ORDERS &&
			 u.nr_attach_orders == ORDERS,
			 "every order of the section");
	for (i = 0; i < ORDERS; i++) {
		__u32 relation = get_le32(bp + ORDER(i) + 4);
		size_t size;

		__CPROVER_assert(!upatch_attach_order_view(&u, i, &order),
				 "viewed");
		__CPROVER_assert(order.program < PROGRAMS,
				 "an order of a program of the section");
		__CPROVER_assert(relation == (order.before ?
					      UPATCH_ATTACH_ORDER_BEFORE :
					      UPATCH_ATTACH_ORDER_AFTER),
				 "to run before the upatch, or after it");
		__CPROVER_assert((const __u8 *)order.upatch == next &&
				 upatch_named(order.upatch),
				 "a upatch name where the bytes before end");
		size = strlen(order.upatch) + 1;
		__CPROVER_assert(size <= (size_t)(bp + SIZE - next),
				 "inside the section with its NUL");
		__CPROVER_assert(!prev_name || prev_program < order.program ||
				 (prev_program == order.program &&
				  strcmp(prev_name, order.upatch) < 0),
				 "after the order before it, by program and then by name");
		prev_name = order.upatch;
		prev_program = order.program;
		next += size;
	}
	__CPROVER_assert(next == bp + SIZE, "the last name ends the section");
	__CPROVER_assert(upatch_attach_order_view(&u, ORDERS, &past) ==
			 -ENOENT && !past.upatch, "no order past the last");
	orders_fit(&u);
}

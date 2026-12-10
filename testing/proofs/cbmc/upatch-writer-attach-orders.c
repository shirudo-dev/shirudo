// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The orders collect_attach_orders() of package.c takes from .rodata that
 * holds one struct attach_order of any bytes, for an object with a tcx
 * program and an XDP program: none from other bytes than an order's, and
 * an entry for each name only where the build goes on. LEN picks the
 * places that hold a name, as any_order() says.
 */

#define ATTACH_SCRIPT
#include "upatch-writer-decoders.c"

#define PROGRAMS	2
#define SLOTS		2

static const char own[] = "u2";

void pr_err(const char *fmt, ...)
{
}

/* Two entries at most, by program and then by name. */
void qsort(void *base, size_t nmemb, size_t size,
	   int (*compare)(const void *, const void *))
{
	struct attach_order_name *order = base, first;

	__CPROVER_assert(nmemb <= 2 && size == sizeof(*order),
			 "two entries at most");
	if (nmemb < 2 || compare(&order[0], &order[1]) <= 0)
		return;
	first = order[0];
	order[0] = order[1];
	order[1] = first;
}

/* u0, u1 or u2. */
static void any_name(char *name)
{
	__u32 idx;

	__CPROVER_assume(idx <= 2);
	short_name(name, 'u', idx);
}

/*
 * An order of any bytes that names p0, p1 or p2, with a upatch in the
 * places LEN says: 0 and 3 the first each way, 0 without an attach
 * manifest, 1 the first to run before and maybe the second, 2 the same
 * to run after, 4 and 5 a second place without the first, 6 none. With
 * any place either way, the count of entries before each one is added
 * depends on the data, and CBMC then writes every entry of the table at
 * each.
 */
static const struct attach_order *any_order(void)
{
	struct attach_order *o = any_bytes(sizeof(*o));
	bool second;
	__u32 program, i;

	__CPROVER_assume(program <= 2);
	short_name(o->program, 'p', program);
	for (i = 0; i < UPATCH_ATTACH_ORDER_NAMES_MAX; i++) {
		o->before[i][0] = '\0';
		o->after[i][0] = '\0';
	}
	switch (LEN) {
	case 0:
	case 3:
		any_name(o->before[0]);
		any_name(o->after[0]);
		break;
	case 1:
		any_name(o->before[0]);
		if (second)
			any_name(o->before[1]);
		break;
	case 2:
		any_name(o->after[0]);
		if (second)
			any_name(o->after[1]);
		break;
	case 4:
		any_name(o->before[1]);
		break;
	case 5:
		any_name(o->after[1]);
		break;
	}
	return o;
}

static bool same(const char *a, const char *b)
{
	return a[0] == b[0] && a[1] == b[1] && a[2] == b[2];
}

/* Whether an entry is a name of the list its way says. */
static bool slot(const struct attach_order_name *e,
		 const char names[][UPATCH_NAME_MAX], __u32 relation)
{
	__u32 i;

	if (e->relation != relation)
		return false;
	for (i = 0; i < SLOTS; i++) {
		if (names[i][0] && e->upatch == names[i])
			return true;
	}
	return false;
}

void harness(void)
{
	struct attach_program_name programs[PROGRAMS] = {
		{ .name = "p0", .section = "tcx/egress", .section_len = 10 },
		{ .name = "p1", .section = "xdp.frags", .section_len = 9 },
	};
	struct attach_script script = {
		.nr_sources = !!LEN,
		.programs = programs,
		.nr_programs = PROGRAMS,
	};
	const struct attach_order *o = any_order();
	__u32 used, i;
	int ret;

	used = !!o->before[0][0] + !!o->before[1][0] + !!o->after[0][0] +
	       !!o->after[1][0];
	ret = collect_attach_orders((const __u8 *)o, sizeof(*o), own, &script);
	if (get_le32(&o->magic) != ATTACH_ORDER_MAGIC ||
	    get_le16(&o->version) != UPATCH_ATTACH_SCRIPT_VERSION) {
		__CPROVER_assert(!ret && !script.nr_orders && !script.orders,
				 "no order in other bytes");
		return;
	}
	if (ret) {
		__CPROVER_assert(ret < 0, "an error");
		xfree(script.orders,
		      UPATCH_ATTACH_ORDERS_MAX * sizeof(*script.orders));
		return;
	}
	__CPROVER_assert(LEN, "an order goes with a manifest");
	__CPROVER_assert(!get_le16(&o->reserved), "nothing reserved");
	__CPROVER_assert(same(o->program, programs[0].name),
			 "an order of the tcx program");
	__CPROVER_assert(used && script.nr_orders == used,
			 "an entry for each name, and one at least");
	__CPROVER_assert(LEN != 4 && LEN != 5,
			 "each list used from its first place");
	for (i = 0; i < SLOTS; i++) {
		const struct attach_order_name *e = &script.orders[i];

		if (i >= script.nr_orders)
			break;
		__CPROVER_assert(!e->program, "of the tcx program");
		__CPROVER_assert(slot(e, o->before,
				      UPATCH_ATTACH_ORDER_BEFORE) ||
				 slot(e, o->after, UPATCH_ATTACH_ORDER_AFTER),
				 "a name of the list its way says");
		__CPROVER_assert(!same(e->upatch, own), "another upatch");
		__CPROVER_assert(!i || strcmp(e[-1].upatch, e->upatch) < 0,
				 "after the name before it, so each once");
	}
	xfree(script.orders,
	      UPATCH_ATTACH_ORDERS_MAX * sizeof(*script.orders));
}

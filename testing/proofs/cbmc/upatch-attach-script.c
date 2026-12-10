// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The ATTACH_SCRIPT section of a .upatch, for sections of every length
 * that name up to PROGRAMS_MAX programs and hold no order:
 * util/upatch.c keeps one only with 1 to UPATCH_ATTACH_SOURCES_MAX
 * sources and its programs, each named and with at least one byte, the
 * sources and then the section names end to end from where the entries
 * end to where the section does, under a function name, a language, an
 * API version and the name of an export function, which ends and may be
 * empty. upatch-attach-orders.c has the sections with orders,
 * whose names CBMC scans only at a length it knows.
 */

#include "proof.h"
#include "../../../util/upatch.c"

#define PROGRAMS_MAX	2

static bool named(const char *s, size_t size)
{
	return s[0] && memchr(s, '\0', size);
}

void harness(void)
{
	struct upatch_attach_script_view script;
	struct upatch_attach_order_view order;
	struct upatch_attach_program_view prog;
	struct upatch_attach_source_view src;
	struct upatch u = {};
	const __u8 *next;
	__u32 len, i;
	__u8 *bp;

	bp = any_bytes(len);
	/* One source at least, so a section this short holds no more programs. */
	__CPROVER_assume(len < 24 || get_le32(bp + 20) <= PROGRAMS_MAX ||
			 len < sizeof(struct upatch_attach_script) +
			       sizeof(struct upatch_attach_source) +
			       (PROGRAMS_MAX + 1) *
			       sizeof(struct upatch_attach_program));
	__CPROVER_assume(len < 28 || !get_le32(bp + 24));
	u.map = bp;
	u.map_size = len;
	if (!parse_attach_script(&u, bp, len)) {
		__CPROVER_assert(!u.attach_script && !u.nr_attach_sources &&
				 !u.nr_attach_programs && !u.nr_attach_orders,
				 "nothing kept of a refused section");
		__CPROVER_assert(upatch_attach_script_view(&u, &script) ==
				 -ENOENT &&
				 upatch_attach_source_view(&u, 0, &src) ==
				 -ENOENT && !src.source &&
				 upatch_attach_program_view(&u, 0, &prog) ==
				 -ENOENT && !prog.section &&
				 upatch_attach_order_view(&u, 0, &order) ==
				 -ENOENT && !order.upatch,
				 "no script to view");
		return;
	}
	__CPROVER_assert(u.attach_script == bp &&
			 u.nr_attach_sources == get_le32(bp + 16) &&
			 u.nr_attach_sources &&
			 u.nr_attach_sources <= UPATCH_ATTACH_SOURCES_MAX &&
			 u.nr_attach_programs == get_le32(bp + 20) &&
			 u.nr_attach_programs <= PROGRAMS_MAX &&
			 !u.nr_attach_orders && !get_le32(bp + 28),
			 "the whole section, its counts and nothing reserved");
	__CPROVER_assert(!upatch_attach_script_view(&u, &script) &&
			 script.nr_sources == u.nr_attach_sources &&
			 script.nr_programs == u.nr_attach_programs &&
			 !script.nr_orders &&
			 script.language && script.api_version &&
			 named(script.entrypoint, sizeof(script.entrypoint)) &&
			 memchr(script.export, '\0', sizeof(script.export)),
			 "a language, an API, a function name and an export name that ends");
	next = bp + sizeof(struct upatch_attach_script) +
	       u.nr_attach_sources * sizeof(struct upatch_attach_source) +
	       u.nr_attach_programs * sizeof(struct upatch_attach_program);
	for (i = 0; i < UPATCH_ATTACH_SOURCES_MAX; i++) {
		if (i >= u.nr_attach_sources)
			break;
		__CPROVER_assert(!upatch_attach_source_view(&u, i, &src),
				 "viewed");
		__CPROVER_assert(named(src.name, sizeof(src.name)),
				 "a terminated name");
		__CPROVER_assert((const __u8 *)src.source == next &&
				 src.source_len &&
				 src.source_len <= (size_t)(bp + len - next),
				 "a source inside the section, where the one before ends");
		next += src.source_len;
	}
	__CPROVER_assert(upatch_attach_source_view(&u, u.nr_attach_sources,
						   &src) == -ENOENT &&
			 !src.source, "none past the last");
	for (i = 0; i < PROGRAMS_MAX; i++) {
		if (i >= u.nr_attach_programs)
			break;
		__CPROVER_assert(!upatch_attach_program_view(&u, i, &prog),
				 "viewed");
		__CPROVER_assert(named(prog.name, sizeof(prog.name)),
				 "a terminated program name");
		__CPROVER_assert((const __u8 *)prog.section == next &&
				 prog.section_len &&
				 prog.section_len <= (size_t)(bp + len - next),
				 "a section name inside the section, where the bytes before end");
		next += prog.section_len;
	}
	__CPROVER_assert(next == bp + len,
			 "the last section name, or the last source, ends the section");
	__CPROVER_assert(upatch_attach_program_view(&u, u.nr_attach_programs,
						    &prog) == -ENOENT &&
			 !prog.section, "no program past the last");
	__CPROVER_assert(upatch_attach_order_view(&u, 0, &order) == -ENOENT &&
			 !order.upatch, "no order");
}

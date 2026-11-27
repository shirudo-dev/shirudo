// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The KLPM section of a klp .upatch, for sections of every length that
 * declare up to NR_MAX builds, or any count at all where the section has
 * no room for NR_MAX + 1 entries: util/upatch.c reads only the table the
 * section holds, and every build it views has a build ID of 1 to 64
 * bytes, a terminated release and a module inside the section, behind
 * the table and behind the module before it.
 */

#define PROOF_MEMCHR_QUANTIFIED
#include "proof.h"
#include "../../../util/upatch.c"

#define NR_MAX	2

static const __u8 *viewed(const struct upatch *u, __u32 idx,
			  const __u8 *prev_end)
{
	const __u8 *table_end, *end, *module;
	struct upatch_klp_view b;
	__u32 flags;

	table_end = u->signed_klp + sizeof(struct upatch_klp_header) +
		    upatch_klp_builds(u, &flags) *
		    sizeof(struct upatch_klp_build);
	end = u->signed_klp + u->signed_klp_len;
	__CPROVER_assert(!upatch_klp_build(u, idx, &b), "viewed");
	module = b.module;
	__CPROVER_assert(b.module_len && module >= table_end &&
			 module >= prev_end && module <= end &&
			 b.module_len <= (size_t)(end - module),
			 "a module inside the section, behind the table and the module before");
	__CPROVER_assert(b.build_id_len &&
			 b.build_id_len <= UPATCH_BUILD_ID_MAX &&
			 b.build_id >= u->signed_klp &&
			 b.build_id + UPATCH_BUILD_ID_MAX <= table_end,
			 "a build ID in its entry");
	__CPROVER_assert(memchr(b.release, '\0', UPATCH_KLP_RELEASE_MAX) &&
			 b.release[0], "a terminated release");
	return module + b.module_len;
}

void harness(void)
{
	struct upatch_klp_view b;
	const __u8 *prev_end;
	struct upatch u = {};
	__u32 len, i, flags;
	__u8 *p;

	p = any_bytes(len);
	__CPROVER_assume(len < 16 || get_le32(p + 12) <= NR_MAX ||
			 len < sizeof(struct upatch_klp_header) +
			       (NR_MAX + 1) * sizeof(struct upatch_klp_build));
	u.map = p;
	u.map_size = len;
	if (!parse_klp(p, len)) {
		__CPROVER_assert(upatch_klp_builds(&u, &flags) == 0 &&
				 !flags, "no builds of a refused section");
		return;
	}
	u.signed_klp = p;
	u.signed_klp_len = len;
	__CPROVER_assert(upatch_klp_builds(&u, &flags) == get_le32(p + 12) &&
			 get_le32(p + 12) && flags == UPATCH_KLP_REPLACE,
			 "its count and the replace flag");
	prev_end = p;
	for (i = 0; i < NR_MAX; i++)
		if (i < get_le32(p + 12))
			prev_end = viewed(&u, i, prev_end);
	__CPROVER_assert(upatch_klp_build(&u, get_le32(p + 12), &b) ==
			 -ENOENT && !b.module, "none past the last");
}

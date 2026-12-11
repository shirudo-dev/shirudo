// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The policy maps section of a .upatch, for sections of LEN bytes, each
 * length proofs.list names: util/upatch.c accepts one only when it is 16
 * bytes with its magic and version and names two distinct maps of the
 * upatch; a refusal writes nothing.
 */

#include "proof.h"
#include "../../../util/upatch.c"

void harness(void)
{
	__u32 nr_maps, idx, socket_idx;
	const __u32 unset = 0xdeadbeef;
	const size_t len = LEN;
	__u8 *p;

	p = any_bytes(len);
	idx = unset;
	socket_idx = unset;
	if (!parse_policy_maps(p, len, nr_maps, &idx, &socket_idx)) {
		__CPROVER_assert(idx == unset && socket_idx == unset,
				 "a refusal writes nothing");
		return;
	}
	__CPROVER_assert(len == sizeof(struct upatch_policy_maps),
			 "a section of 16 bytes");
	__CPROVER_assert(get_le32(p) == UPATCH_POLICY_MAPS_MAGIC &&
			 get_le32(p + 4) == UPATCH_POLICY_MAPS_VERSION,
			 "its magic and version");
	__CPROVER_assert(idx == get_le32(p + 8) &&
			 socket_idx == get_le32(p + 12),
			 "the maps it names");
	__CPROVER_assert(idx < nr_maps && socket_idx < nr_maps &&
			 idx < UPATCH_MAPS_MAX &&
			 socket_idx < UPATCH_MAPS_MAX && idx != socket_idx,
			 "two distinct maps of the upatch");
}

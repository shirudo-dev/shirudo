// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * netlink_attr_first() of util/netlink.c, which finds an attribute in an
 * answer of the kernel for an attach script, on every buffer of LEN bytes
 * and every type: a payload it returns lies inside the buffer behind the
 * first header of that type in a run of attributes that fit, and it
 * returns none, and writes no length, where that run has no such header.
 */

#include "proof.h"
/* NLA_HDRLEN casts the negative ~(NLA_ALIGNTO - 1) on purpose. */
#pragma CPROVER check push
#pragma CPROVER check disable "conversion"
#include "../../../util/netlink.c"
#pragma CPROVER check pop

#define ATTR_HEADER	4u
#define NO_LENGTH	(~(size_t)0)

static __u16 le16_at(const __u8 *data, size_t off)
{
	return (__u16)(data[off] | data[off + 1] << 8);
}

/*
 * Where the first attribute of the type starts among those that fit one
 * after another from the start of the buffer, or LEN.
 */
static size_t first_of_type(const __u8 *data, __u16 type)
{
	size_t off = 0;

	while (LEN - off >= ATTR_HEADER) {
		__u16 size = le16_at(data, off);

		if (size < ATTR_HEADER || size > LEN - off)
			break;
		if ((le16_at(data, off + 2) & 0x3fff) == type)
			return off;
		if ((size + 3u) / 4 * 4 > LEN - off)
			break;
		off += (size + 3u) / 4 * 4;
	}
	return LEN;
}

void harness(void)
{
	const __u8 *data = any_bytes(LEN);
	size_t len = NO_LENGTH, at;
	const __u8 *payload;
	__u16 type;

	payload = netlink_attr_first(data, LEN, type, &len);
	at = first_of_type(data, type);
	if (!payload) {
		__CPROVER_assert(at == LEN, "none where no attribute has the type");
		__CPROVER_assert(len == NO_LENGTH, "no length without a payload");
		return;
	}
	__CPROVER_assert(at < LEN && payload == data + at + ATTR_HEADER,
			 "the payload of the first attribute of the type");
	__CPROVER_assert(len == le16_at(data, at) - ATTR_HEADER,
			 "the length its header gives");
	__CPROVER_assert(len <= LEN - at - ATTR_HEADER,
			 "a payload inside the buffer");
}

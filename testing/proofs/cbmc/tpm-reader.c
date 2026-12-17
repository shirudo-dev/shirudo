// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The reader of util/tpm_wire.c, through which its parsers take every field
 * of a TPM structure, for every input of any size and every field size: a
 * read stays inside what is left, keeps the position and what is left
 * summing to the input's end, and a sized field fits its bound.
 */

#include "proof.h"
#include "../../../util/tpm_wire.c"

static void fixed_read(struct reader *r, __u8 *out, size_t want)
{
	const __u8 *start = r->p;
	size_t left = r->left, n = 0, consumed = 0, i;
	__u8 before;
	int ret;

	__CPROVER_assume(i < TPM_NAME_LEN);
	before = out[i];
	if (left >= 2) {
		n = ((__u16)start[0] << 8) | start[1];
		consumed = 2;
		if (n <= left - 2 && n <= want)
			consumed += n;
	}
	ret = get2b_fixed(r, out, want);
	__CPROVER_assert(r->p == start + consumed && r->left == left - consumed,
			 "fixed read advances through the accepted sized field");
	__CPROVER_assert((ret == 0) ==
			 (left >= 2 && n == want && n <= left - 2),
			 "fixed read accepts exactly the requested size");
	__CPROVER_assert(!ret || ret == -EINVAL, "fixed read error");
	if (ret)
		__CPROVER_assert(out[i] == before, "failed fixed read leaves output");
	else if (i < want)
		__CPROVER_assert(out[i] == start[2 + i], "fixed read copies bytes");
	else
		__CPROVER_assert(out[i] == before, "fixed read leaves trailing bytes");
}

void harness(void)
{
	size_t left, max, n, name_len;
	const __u8 *start, *data;
	__u8 name[TPM_NAME_LEN];
	struct reader r;
	__u64 v64;
	__u32 v32;
	__u16 v16;
	int which;
	__u8 v8;

	start = any_bytes(left);
	r.p = start;
	r.left = left;
	switch (which) {
	case 0:
		if (get8(&r, &v8))
			return;
		break;
	case 1:
		if (get16(&r, &v16))
			return;
		break;
	case 2:
		if (get32(&r, &v32))
			return;
		break;
	case 3:
		if (get64(&r, &v64))
			return;
		break;
	case 4:
		if (get2b(&r, &data, &n, max))
			return;
		__CPROVER_assert(n <= max && data >= start &&
				 data + n == r.p, "a field inside the input");
		break;
	case 5:
		__CPROVER_assume(max <= TPM_NAME_LEN);
		fixed_read(&r, name, max);
		break;
	default:
		if (get_name(&r, name, &name_len))
			return;
		__CPROVER_assert(name_len <= TPM_NAME_LEN, "a name that fits");
		break;
	}
	__CPROVER_assert(r.p >= start &&
			 (size_t)(r.p - start) + r.left == left,
			 "what is left ends with the input");
}

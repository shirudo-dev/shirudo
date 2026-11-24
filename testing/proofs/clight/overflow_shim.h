/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

static _Bool clight_mul_u64_u32(__u64 a, __u32 b, __u64 *out)
{
	*out = a * b;
	return b != 0 && a > ~(__u64)0 / b;
}

static _Bool clight_add_u64(__u64 a, __u64 b, __u64 *out)
{
	__u64 sum = a + b;

	*out = sum;
	return sum < a;
}

#if defined(EXPORT_FOR_CLIGHT)
#define __builtin_mul_overflow clight_mul_u64_u32
#define __builtin_add_overflow clight_add_u64
#endif

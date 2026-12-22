// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The read of a .upatch header, which the index of Java shields is built
 * from, by upatch_read_header() of util/upatch.c and its read_prefix(),
 * on a file of 0, 359, 360 or 361 bytes of any value that pread()
 * returns in two pieces, the first of 1 or 359 bytes, with a signal at
 * no read, the first or the second, and a read error of any errno at no
 * read, the first or the second, each case one LEN. read_prefix()
 * returns the file's first 360 bytes, -EIO for a file shorter than that
 * and a read error's errno, and a signal changes nothing.
 * upatch_read_header() gives -EINVAL for a short file and a read error's
 * errno, EIO read as -EINVAL, and a refusal leaves no field set. The
 * upatch-header proof covers what parse_header() makes of the bytes.
 */

#include <errno.h>
#include <stdbool.h>

#include "proof.h"
#include "../../../util/upatch.c"

/* LEN is the read that fails, then the one stopped, then the pieces, then the file. */
#define FAIL_AT (LEN % 3)
#define STOP_AT (LEN / 3 % 3)
#define FIRST (LEN / 9 % 2 ? 359 : 1)
#define SIZE_CASE (LEN / 18)
#define SIZE (SIZE_CASE == 0 ? 0 : SIZE_CASE == 1 ? 359 : \
	      SIZE_CASE == 2 ? 360 : 361)

static int proof_errno;
static __u8 *file;
static size_t calls;
static bool failed;
static int fail_errno;

int *__errno_location(void)
{
	return &proof_errno;
}

/* Call 1 and 2 of each read: stopped by a signal, failed, or data. */
ssize_t pread(int fd, void *buf, size_t n, off_t off)
{
	calls++;
	if (calls == STOP_AT) {
		errno = EINTR;
		return -1;
	}
	if (calls == FAIL_AT + (STOP_AT && STOP_AT <= FAIL_AT)) {
		failed = true;
		errno = fail_errno;
		return -1;
	}
	if ((size_t)off >= SIZE)
		return 0;
	if (n > SIZE - (size_t)off)
		n = SIZE - (size_t)off;
	if (!off && n > FIRST)
		n = FIRST;
	memcpy(buf, file + off, n);
	return n;
}

static bool zero(const struct upatch_host_header *h)
{
	const __u8 *p = (const __u8 *)h;
	size_t i;

	for (i = 0; i < sizeof(*h); i++)
		if (p[i])
			return false;
	return true;
}

void harness(void)
{
	struct upatch_host_header h;
	__u8 buf[UPATCH_HEADER_SIZE];
	int ret, e;

	file = any_bytes(SIZE);
	/* A static is zero; the error comes from a local, which is any. */
	__CPROVER_assume(e > 0 && e < 4096 && e != EINTR);
	fail_errno = e;

	ret = read_prefix(3, buf, sizeof(buf));
	if (failed) {
		__CPROVER_assert(ret == -fail_errno, "a read error, its errno");
	} else if (SIZE < UPATCH_HEADER_SIZE) {
		__CPROVER_assert(ret == -EIO, "a short file, -EIO");
	} else {
		__CPROVER_assert(!ret, "a whole header read");
		__CPROVER_assert(!memcmp(buf, file, sizeof(buf)), "the file's first bytes");
	}

	calls = 0;
	failed = false;
	ret = upatch_read_header(3, &h);
	if (failed)
		__CPROVER_assert(ret == (fail_errno == EIO ? -EINVAL : -fail_errno),
				 "a read error, its errno, -EIO as -EINVAL");
	else if (SIZE < UPATCH_HEADER_SIZE)
		__CPROVER_assert(ret == -EINVAL, "a short file has no header");
	if (ret)
		__CPROVER_assert(zero(&h), "a refusal leaves no field");
}

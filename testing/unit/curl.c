// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

#include "curl.h"
#include "curl_test.h"
#include "unit.h"

static struct curl_slist *freed_headers;

void __wrap_curl_slist_free_all(struct curl_slist *headers)
{
	freed_headers = headers;
}

static void sensitive_header_is_scrubbed_before_free(void)
{
	static const char header[] = "Authorization: Bearer secret";
	static const __u8 zero[sizeof(header)];
	struct curl_slist *headers;
	char *data;

	headers = curl_slist_append(NULL, header);
	ASSERT_TRUE(headers);
	data = headers->data;
	curl_slist_free_sensitive(headers);
	ASSERT_TRUE(freed_headers);
	EXPECT_MEMEQ(data, zero, sizeof(header));
	__real_curl_slist_free_all(freed_headers);
	freed_headers = NULL;
}

/* A reply up to its cap is held whole; a byte more ends the transfer. */
static void buffer_sink_takes_up_to_its_cap(void)
{
	char buf[8], data[] = "abcdefgh";
	struct curl_sink_buffer sink = { .buf = buf, .cap = sizeof(buf) };

	EXPECT_EQ(curl_sink_buffer_write(data, 1, 5, &sink), 5);
	EXPECT_EQ(curl_sink_buffer_write(data + 5, 3, 1, &sink), 3);
	EXPECT_EQ(sink.len, 8);
	EXPECT_MEMEQ(buf, "abcdefgh", 8);
	EXPECT_FALSE(sink.too_big);
	EXPECT_EQ(curl_sink_buffer_write(data, 1, 1, &sink), 0);
	EXPECT_TRUE(sink.too_big);
	EXPECT_EQ(sink.len, 8);
}

/* A size and count whose product overflows is refused, not wrapped. */
static void buffer_sink_refuses_an_overflowing_count(void)
{
	char buf[8], data[] = "a";
	struct curl_sink_buffer sink = { .buf = buf, .cap = sizeof(buf) };

	EXPECT_EQ(curl_sink_buffer_write(data, SIZE_MAX / 2 + 1, 2, &sink), 0);
	EXPECT_TRUE(sink.too_big);
	EXPECT_EQ(sink.len, 0);
}

/*
 * A body up to the limit reaches the descriptor; past it -EFBIG, and a
 * write that fails leaves its error.
 */
static void fd_sink_writes_up_to_its_limit(void)
{
	char data[] = "abcdefgh", back[8];
	struct curl_sink_fd sink = { .limit = 6 };
	int fd;

	fd = memfd_create("curl-sink", MFD_CLOEXEC);
	ASSERT_TRUE(fd >= 0);
	sink.fd = fd;
	EXPECT_EQ(curl_sink_fd_write(data, 1, 6, &sink), 6);
	EXPECT_EQ(sink.written, 6);
	EXPECT_EQ(sink.err, 0);
	EXPECT_EQ(curl_sink_fd_write(data, 1, 1, &sink), 0);
	EXPECT_EQ(sink.err, -EFBIG);
	EXPECT_EQ(pread(fd, back, sizeof(back), 0), 6);
	EXPECT_MEMEQ(back, "abcdef", 6);
	close(fd);

	sink = (struct curl_sink_fd){ .fd = -1, .limit = 6 };
	EXPECT_EQ(curl_sink_fd_write(data, 1, 1, &sink), 0);
	EXPECT_EQ(sink.err, -EBADF);
	EXPECT_EQ(sink.written, 0);
}

static const struct unit_case cases[] = {
	UNIT_CASE(sensitive_header_is_scrubbed_before_free),
	UNIT_CASE(buffer_sink_takes_up_to_its_cap),
	UNIT_CASE(buffer_sink_refuses_an_overflowing_count),
	UNIT_CASE(fd_sink_writes_up_to_its_limit),
	{}
};

UNIT_SUITE(curl, cases);

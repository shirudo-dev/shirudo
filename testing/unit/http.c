// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>

#include "http.h"
#include "unit.h"

#define REPLY_MAX	4096

static void only_https_is_requested(void)
{
	static const char *const urls[] = {
		"http://127.0.0.1:1/v1/enroll",
		"file:///etc/hostname",
		"ftp://127.0.0.1:1/",
	};
	struct http_reply reply;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(urls); i++) {
		EXPECT_EQ(http_post_json(urls[i], NULL, "{}", 2, REPLY_MAX,
					 &reply), -EPROTONOSUPPORT);
		EXPECT_EQ(reply.len, 0U);
		http_reply_free(&reply);
	}
}

static void closed_port_is_unreachable(void)
{
	struct http_reply reply;

	EXPECT_EQ(http_post_json("https://127.0.0.1:1/v1/enroll", NULL, "{}",
				 2, REPLY_MAX, &reply), -EHOSTUNREACH);
	EXPECT_EQ(reply.status, 0);
	http_reply_free(&reply);
	EXPECT_TRUE(!reply.body);
}

static void reply_needs_room(void)
{
	struct http_reply reply;

	EXPECT_EQ(http_post_json("https://127.0.0.1:1/", NULL, "{}", 2, 0,
				 &reply), -EINVAL);
	http_reply_free(&reply);
}

static const struct unit_case cases[] = {
	UNIT_CASE(only_https_is_requested),
	UNIT_CASE(closed_port_is_unreachable),
	UNIT_CASE(reply_needs_room),
	{}
};

UNIT_SUITE(http, cases);

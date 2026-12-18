// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <string.h>

#include <shirudo/types.h>

#include "upatches/metrics-bridge/metric_path.h"
#include "unit.h"

#define NONCE "0123456789abcdef0123456789abcdef"

static bool parse(const char *text, struct metric_key *key, char *token, __u64 *value)
{
	char path[METRIC_PATH_LEN] = {};

	memcpy(path, text, strlen(text) + 1);
	return metric_parse(path, strlen(text) + 1, key, token, value);
}

static void parses_a_process_report(void)
{
	struct metric_key key = {};
	char nonce[JAVA_METRICS_NONCE_LEN] = {};
	__u64 value;

	ASSERT_TRUE(parse(METRIC_PREFIX "c/" NONCE "/pqctls.pin_rewrites/1", &key, nonce, &value));
	EXPECT_EQ(key.kind, METRIC_COUNTER);
	EXPECT_STREQ(key.name, "pqctls.pin_rewrites");
	EXPECT_MEMEQ(nonce, NONCE, JAVA_METRICS_NONCE_LEN);
	EXPECT_UEQ(value, 1);
}

static void rejects_truncated_nonce_and_large_value(void)
{
	struct metric_key key = {};
	char nonce[JAVA_METRICS_NONCE_LEN] = {};
	__u64 value;

	EXPECT_FALSE(parse(METRIC_PREFIX "c/0123456789abcdef/pqctls.pin_rewrites/1",
			   &key, nonce, &value));
	EXPECT_FALSE(parse(METRIC_PREFIX "c/" NONCE "/pqctls.pin_rewrites/1000000000000000000",
			   &key, nonce, &value));
	EXPECT_FALSE(parse(METRIC_PREFIX "c/" NONCE "/pqctls.pin_rewrites/1/",
			   &key, nonce, &value));
}

static const struct unit_case cases[] = {
	UNIT_CASE(parses_a_process_report),
	UNIT_CASE(rejects_truncated_nonce_and_large_value),
	{}
};

UNIT_SUITE(metric_path, cases);

// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "proof.h"
#include "../../../bpf/lib/java_metrics_abi.h"
#include "../../../upatches/metrics-bridge/metric_path.h"

void harness(void)
{
	struct metric_key key = {};
	char token[JAVA_METRICS_NONCE_LEN];
	const char *path = (const char *)any_bytes(METRIC_PATH_LEN);
	__u32 len;
	__u64 n;

	if (!metric_parse(path, len, &key, token, &n))
		return;
	__CPROVER_assert(key.kind == METRIC_COUNTER || key.kind == METRIC_GAUGE,
			 "only counter and gauge reports parse");
	__CPROVER_assert(key.name[0] != '\0' && key.name[METRIC_NAME_LEN - 1] == '\0',
			 "the metric name is nonempty and terminated");
	__CPROVER_assert(n <= 999999999999999999ULL, "the value fits 18 digits");
}

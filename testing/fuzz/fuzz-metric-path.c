// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <stdlib.h>
#include <string.h>

#include "fuzz.h"
#include <shirudo/types.h>

#include "upatches/metrics-bridge/metric_path.h"

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	struct metric_key key = {};
	char token[JAVA_METRICS_NONCE_LEN];
	char path[METRIC_PATH_LEN] = {};
	__u64 n;
	size_t i;

	if (size < METRIC_PREFIX_LEN || size >= sizeof(path))
		return 0;
	memcpy(path, data, size);
	if (!metric_parse(path, size + 1, &key, token, &n))
		return 0;
	if (key.kind != METRIC_COUNTER && key.kind != METRIC_GAUGE)
		abort();
	if (!key.name[0] || !memchr(key.name, '\0', sizeof(key.name)) ||
	    n > 999999999999999999ULL)
		abort();
	for (i = 0; i < sizeof(token); i++)
		if (!metric_hex_char(token[i]))
			abort();
	return 0;
}

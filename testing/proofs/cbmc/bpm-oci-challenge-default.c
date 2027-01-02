// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include "proof.h"

char *observed_strchr(const char *s, int c);
#define strchr observed_strchr
#include "../../../util/bpm_oci.c"
#include "bpm-oci-challenge-model.h"
#undef strchr

#define PARAM_MAX 17

_Static_assert(PATH_MAX == 4096, "realm capacity");

static const char *trace_header;
static size_t trace_offsets[2], trace_count;
static bool trace_scans;

char *observed_strchr(const char *s, int c)
{
	if (trace_scans && c == ',') {
		__CPROVER_assert(trace_count < 2, "comma scan trace fits");
		trace_offsets[trace_count++] = (size_t)(s - trace_header);
	}
	while (*s && *s != c)
		s++;
	return *s == c ? (char *)s : NULL;
}

static void scan_witness(const char *header, size_t second)
{
	char realm[PARAM_MAX + 1] = {}, service[PARAM_MAX + 1] = {};
	char scope[PARAM_MAX + 1] = {};
	int ret;

	trace_header = header;
	trace_count = 0;
	trace_scans = true;
	ret = parse_challenge(header, realm, PATH_MAX, service, 256, scope, 512);
	trace_scans = false;
	__CPROVER_assert(ret == -EINVAL && trace_count == 2 &&
			 trace_offsets[0] == 7 && trace_offsets[1] == second,
			 "unknown field and trailing separators scan twice");
}

void harness(void)
{
	/* The bounded input cannot fill any of the production capacities. */
	char realm[PARAM_MAX + 1] = {}, service[PARAM_MAX + 1] = {};
	char scope[PARAM_MAX + 1] = {};
	char want_realm[PARAM_MAX + 1] = {}, want_service[PARAM_MAX + 1] = {};
	char want_scope[PARAM_MAX + 1] = {};
	char header[6 + PARAM_MAX + 1];
	char *params = any_bytes(PARAM_MAX);
	size_t i, len;
	int ret, expected;

	for (i = 0; i < 6; i++) {
		bool upper;

		header[i] = upper ? "BEARER"[i] : "bearer"[i];
	}
	memcpy(header + 6, params, PARAM_MAX);
	header[sizeof(header) - 1] = 0;
	len = strlen(header);
	ret = parse_challenge(header, realm, PATH_MAX, service, 256, scope, 512);
	expected = challenge_model(header, len, want_realm, PATH_MAX,
				   want_service, 256, want_scope, 512);
	__CPROVER_assert(ret == expected &&
			 !memcmp(realm, want_realm, sizeof(want_realm)) &&
			 !memcmp(service, want_service, sizeof(want_service)) &&
			 !memcmp(scope, want_scope, sizeof(want_scope)),
			 "default challenge result and fields match the model");
	scan_witness("Bearer x,", 9);
	scan_witness("Bearer x,,", 10);
}

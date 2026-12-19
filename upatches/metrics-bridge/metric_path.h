/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_METRIC_PATH_H
#define SHIRUDO_METRIC_PATH_H

#ifndef __bpf__
#include <stdbool.h>
#endif

/*
 * A report is a stat() of METRIC_PREFIX<kind>/<nonce>/<name>/<n>, a path
 * that never exists. The nonce is METRIC_NONCE_LEN characters of 0-9 and
 * a-f that java-agent draws once per JVM; the name is 1 to
 * METRIC_NAME_LEN - 1 characters of a-z, 0-9, _ and .; n is 1 to
 * METRIC_DIGITS decimal digits, which cannot overflow a __u64.
 */
#define METRIC_PREFIX		"/.shirudo-m/v2/"
#define METRIC_PREFIX_LEN	(sizeof(METRIC_PREFIX) - 1)
#define METRIC_NAME_LEN		48
#define METRIC_DIGITS		18
#define METRIC_PATH_LEN		128
#define METRIC_NONCE_LEN	32

enum metric_kind {
	METRIC_COUNTER = 'c',
	METRIC_GAUGE = 'g',
};

struct metric_key {
	__u64 cgroup;
	__u8 kind;
	__u8 _pad[7];
	char name[METRIC_NAME_LEN];
};

static inline bool metric_name_char(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
	       c == '_' || c == '.';
}

static inline bool metric_hex_char(char c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

static inline bool metric_parse(const char *path, __u32 len,
				struct metric_key *key,
				char *token, __u64 *n)
{
	__u32 i = METRIC_PREFIX_LEN + 2;
	__u32 name_len = 0;
	__u32 digits = 0;
	__u32 t;
	char c;

	if (len <= METRIC_PREFIX_LEN + 2 || len >= METRIC_PATH_LEN)
		return false;
	if (path[METRIC_PREFIX_LEN] != METRIC_COUNTER &&
	    path[METRIC_PREFIX_LEN] != METRIC_GAUGE)
		return false;
	if (path[METRIC_PREFIX_LEN + 1] != '/')
		return false;
	key->kind = path[METRIC_PREFIX_LEN];

#ifdef __bpf__
#pragma clang loop unroll(disable)
#endif
	for (t = 0; t < METRIC_NONCE_LEN; t++, i++) {
		if (i >= METRIC_PATH_LEN - 1)
			return false;
		c = path[i];
		if (!metric_hex_char(c))
			return false;
		token[t] = c;
	}
	if (i >= METRIC_PATH_LEN - 1 || path[i] != '/')
		return false;
	i++;

#ifdef __bpf__
#pragma clang loop unroll(disable)
#endif
	for (; name_len < METRIC_NAME_LEN - 1; name_len++, i++) {
		if (i >= METRIC_PATH_LEN - 1)
			return false;
		c = path[i];
		if (c == '/')
			break;
		if (!metric_name_char(c))
			return false;
		key->name[name_len] = c;
	}
	if (name_len == 0 || i >= METRIC_PATH_LEN - 1 || path[i] != '/')
		return false;
	i++;

	*n = 0;
#ifdef __bpf__
#pragma clang loop unroll(disable)
#endif
	for (; digits <= METRIC_DIGITS; digits++, i++) {
		if (i >= METRIC_PATH_LEN - 1)
			return false;
		c = path[i];
		if (c == '\0')
			break;
		if (c < '0' || c > '9' || digits == METRIC_DIGITS)
			return false;
		*n = *n * 10 + (c - '0');
	}
	return digits > 0 && i + 1 == len;
}

#endif

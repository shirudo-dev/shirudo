// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * metrics-bridge.bpf.c -- counters and gauges that upatches without direct
 * eBPF map access report with a stat() and an access key. Nothing in this
 * upatch enforces.
 *
 * The path is /.shirudo-m/v1/<kind>/<key>/<name>/<n>, where <kind> is c
 * for a counter, which adds n, or g for a gauge, which sets n. <key> is
 * 16 lowercase hexadecimal characters that the operator gives a reporter
 * when it builds the upatch, and the reporter may use only the names that
 * begin with the prefix paired with its key. The operator lists the pairs
 * in metrics-bridge-reporters.h, which is not in the source tree. Built
 * without it, the table is empty and every report is unauthorized. The
 * path never exists, so the call fails with ENOENT and changes nothing.
 */

#define BPF_NO_KFUNC_PROTOTYPES
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "decoder.h"

char _license[] SEC("license") = "Dual BSD/GPL";

#define EEXIST			17

#define METRIC_PREFIX		"/.shirudo-m/v1/"
#define METRIC_PREFIX_LEN	(sizeof(METRIC_PREFIX) - 1)
#define METRIC_NAME_LEN		48
#define METRIC_DIGITS		18
#define METRIC_KEY_LEN		16
#define METRIC_PREFIX_MAX	24	/* with the terminator */
#define METRIC_REPORTERS	8
#define METRIC_PATH_LEN		128
#define METRIC_ENTRIES		512

enum metric_kind {
	METRIC_COUNTER = 'c',
	METRIC_GAUGE = 'g',
};

enum metric_stat {
	METRIC_STAT_ACCEPTED,
	METRIC_STAT_REJECTED,
	METRIC_STAT_DROPPED,
	METRIC_STAT_UNAUTHORIZED,
	METRIC_STAT_MAX,
};

struct metric_key {
	__u64 cgroup;
	__u8 kind;
	__u8 _pad[7];
	char name[METRIC_NAME_LEN];
};

struct metric_val {
	__u64 value;
	__u64 events;
};

struct metric_reporter {
	char key[METRIC_KEY_LEN + 1];
	char prefix[METRIC_PREFIX_MAX];
};

/*
 * One METRIC_REPORTER("<key>", "<prefix>") per line in the header, at most
 * METRIC_REPORTERS of them. A key may appear on several lines, one for
 * each prefix it may report, and an empty prefix lets a key report every
 * name. The first pass counts the lines and the second checks their
 * sizes, so a header that does not fit stops the build.
 */
#if __has_include("metrics-bridge-reporters.h")
#define METRIC_REPORTER(k, p) + (sizeof(k) != 0 && sizeof(p) != 0)
enum {
	METRIC_REPORTER_COUNT = 0
#include "metrics-bridge-reporters.h"
};

#undef METRIC_REPORTER
_Static_assert(METRIC_REPORTER_COUNT <= METRIC_REPORTERS,
	       "metrics-bridge-reporters.h lists too many reporters");
#define METRIC_REPORTER(k, p)						\
	_Static_assert(sizeof(k) == METRIC_KEY_LEN + 1,			\
		       "a reporter key is 16 characters");		\
	_Static_assert(sizeof(p) <= METRIC_PREFIX_MAX,			\
		       "a reporter prefix is at most 23 characters");
#include "metrics-bridge-reporters.h"
#undef METRIC_REPORTER
#define METRIC_REPORTER(k, p) { k, p },
#endif

static const struct metric_reporter reporters[METRIC_REPORTERS + 1] = {
#if __has_include("metrics-bridge-reporters.h")
#include "metrics-bridge-reporters.h"
#endif
	{ "", "" },
};

const struct decoder_manifest metrics_decoder SEC(".rodata") = {
	.magic = DECODER_MANIFEST_MAGIC,
	.version = UPATCH_DECODER_VERSION,
	.language = UPATCH_DECODER_LANG_LUA,
	.api_version = 1,
	.input_format = UPATCH_DECODER_INPUT_MAP_V1,
	.export_signal = UPATCH_DECODER_EXPORT_METRIC,
	.upatch = "metrics-bridge",
	.map = "metrics",
	.source = "decoders/metrics.lua",
	.entrypoint = "decode",
};

const struct decoder_manifest metric_stats_decoder SEC(".rodata") = {
	.magic = DECODER_MANIFEST_MAGIC,
	.version = UPATCH_DECODER_VERSION,
	.language = UPATCH_DECODER_LANG_LUA,
	.api_version = 1,
	.input_format = UPATCH_DECODER_INPUT_MAP_V1,
	.export_signal = UPATCH_DECODER_EXPORT_METRIC,
	.upatch = "metrics-bridge",
	.map = "metric_stats",
	.source = "decoders/metric_stats.lua",
	.entrypoint = "decode",
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, METRIC_ENTRIES);
	__type(key, struct metric_key);
	__type(value, struct metric_val);
} metrics SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, METRIC_STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} metric_stats SEC(".maps");

/* Only the name pointer of struct filename is read, by CO-RE. */
struct filename___name {
	const char *name;
} __attribute__((preserve_access_index));

static __always_inline void metric_stat_add(__u32 stat)
{
	__u64 *count = bpf_map_lookup_elem(&metric_stats, &stat);

	if (count)
		__sync_fetch_and_add(count, 1);
}

static __always_inline bool metric_name_char(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
	       c == '_' || c == '.';
}

static __always_inline bool metric_hex_char(char c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

/*
 * Parses what follows the prefix: <kind>/<key>/<name>/<n> and nothing
 * after. The key is METRIC_KEY_LEN characters of 0-9 and a-f, the name is
 * 1 to METRIC_NAME_LEN - 1 characters of a-z, 0-9, _ and ., and n is 1 to
 * METRIC_DIGITS decimal digits, which cannot overflow a __u64.
 */
static __always_inline bool metric_parse(const char *path, __u32 len,
					 struct metric_key *key,
					 char *token, __u64 *n)
{
	__u32 i = METRIC_PREFIX_LEN + 2;
	__u32 name_len = 0;
	__u32 digits = 0;
	__u32 t;
	char c;

	if (path[METRIC_PREFIX_LEN] != METRIC_COUNTER &&
	    path[METRIC_PREFIX_LEN] != METRIC_GAUGE)
		return false;
	if (path[METRIC_PREFIX_LEN + 1] != '/')
		return false;
	key->kind = path[METRIC_PREFIX_LEN];

#pragma clang loop unroll(disable)
	for (t = 0; t < METRIC_KEY_LEN; t++, i++) {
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

#pragma clang loop unroll(disable)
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
#pragma clang loop unroll(disable)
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

/*
 * True when a reporter has this key and the name begins with the prefix
 * paired with it. The table ends at the first empty key.
 */
static __always_inline bool metric_authorized(const char *token,
					      const char *name)
{
	__u32 r, j;

#pragma clang loop unroll(disable)
	for (r = 0; r < METRIC_REPORTERS; r++) {
		const struct metric_reporter *rep = &reporters[r];
		__u8 diff = 0;

		if (rep->key[0] == '\0')
			break;
#pragma clang loop unroll(disable)
		for (j = 0; j < METRIC_KEY_LEN; j++)
			diff |= rep->key[j] ^ token[j];
		if (diff)
			continue;
#pragma clang loop unroll(disable)
		for (j = 0; j < METRIC_PREFIX_MAX - 1; j++) {
			if (rep->prefix[j] == '\0')
				return true;
			if (rep->prefix[j] != name[j])
				break;
		}
		if (j == METRIC_PREFIX_MAX - 1)
			return true;
	}
	return false;
}

static __always_inline struct metric_val *metric_find(struct metric_key *key)
{
	struct metric_val zero = {};
	struct metric_val *val;
	int err;

	val = bpf_map_lookup_elem(&metrics, key);
	if (val)
		return val;
	err = bpf_map_update_elem(&metrics, key, &zero, BPF_NOEXIST);
	if (err && err != -EEXIST)
		return NULL;
	return bpf_map_lookup_elem(&metrics, key);
}

static __noinline void metric_report(const char *path, __u32 len)
{
	char token[METRIC_KEY_LEN];
	struct metric_key key = {};
	struct metric_val *val;
	__u64 n;

	if (!metric_parse(path, len, &key, token, &n)) {
		metric_stat_add(METRIC_STAT_REJECTED);
		return;
	}
	if (!metric_authorized(token, key.name)) {
		metric_stat_add(METRIC_STAT_UNAUTHORIZED);
		return;
	}
	key.cgroup = bpf_get_current_cgroup_id();
	val = metric_find(&key);
	if (!val) {
		metric_stat_add(METRIC_STAT_DROPPED);
		return;
	}
	if (key.kind == METRIC_COUNTER)
		__sync_fetch_and_add(&val->value, n);
	else
		__atomic_store_n(&val->value, n, __ATOMIC_RELAXED);
	__sync_fetch_and_add(&val->events, 1);
	metric_stat_add(METRIC_STAT_ACCEPTED);
}

SEC("fexit/getname_flags")
int BPF_PROG(metric_getname, const char *uname, int flags,
	     struct filename *result)
{
	char path[METRIC_PATH_LEN];
	const char *name;
	long len;

	name = BPF_CORE_READ((struct filename___name *)result, name);
	if (bpf_probe_read_kernel(path, METRIC_PREFIX_LEN, name))
		return 0;
	if (__builtin_memcmp(path, METRIC_PREFIX, METRIC_PREFIX_LEN))
		return 0;

	len = bpf_probe_read_kernel_str(path, sizeof(path), name);
	if (len < 0 || (__u32)len >= sizeof(path)) {
		metric_stat_add(METRIC_STAT_REJECTED);
		return 0;
	}
	metric_report(path, len);
	return 0;
}

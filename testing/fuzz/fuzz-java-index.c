// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The index of shields and the JAVA_TOOL_OPTIONS line that a Java load
 * writes, for any list of shields and any buffer size. The input gives
 * the size, the agent's payload and the shields: for each a length, the
 * name and its payload, whose first byte says whether it is held and the
 * eight after it when.
 */

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"
#include "hex.h"
#include "jar.h"
#include "java_agent.h"
#include "malloc.h"
#include "paths.h"
#include "upatch.h"

#include <shirudo/byteorder.h>
#include <shirudo/string.h>

#define HASH	UPATCH_PAYLOAD_HASH_LEN
#define SHIELDS_MAX	64

/* The input's next n bytes, or NULL when it holds fewer. */
static const __u8 *take(const __u8 **data, size_t *size, size_t n)
{
	const __u8 *p = *data;

	if (*size < n)
		return NULL;
	*data += n;
	*size -= n;
	return p;
}

/* cap bytes and no more: ASan sees a write past them. */
static char *buffer(size_t cap)
{
	return xmalloc(cap);
}

/* fmt into want at *off, which the caller sized for every line. */
static __printf(4, 5) void want_add(char *want, size_t size, size_t *off,
				    const char *fmt, ...)
{
	va_list ap;
	int w;

	va_start(ap, fmt);
	w = vstrsprintf(want + *off, size - *off, fmt, ap);
	va_end(ap);
	if (w < 0)
		abort();
	*off += (size_t)w;
}

/*
 * What the index should be, written the plain way: the header, the agent
 * and one line a shield, in the order given.
 */
static char want[SHIELDS_MAX * (UPATCH_NAME_MAX + 2 * HASH + 37) + 128];

static size_t expected_index(const __u8 *agent, const struct java_shield *s,
			     size_t n)
{
	char hex[2 * HASH + 1];
	size_t off = 0;

	hex_encode(agent, HASH, hex);
	want_add(want, sizeof(want), &off, "shirudo-java-index 1\nagent %s\n", hex);
	for (size_t i = 0; i < n; i++) {
		hex_encode(s[i].payload, HASH, hex);
		want_add(want, sizeof(want), &off, "shield %s %s", s[i].name, hex);
		if (s[i].held_at)
			want_add(want, sizeof(want), &off, " %llu", s[i].held_at);
		want_add(want, sizeof(want), &off, "\n");
	}
	return off;
}

/*
 * java_index_format() writes exactly that, NUL-terminated, when it fits
 * in cap with the NUL, and -E2BIG otherwise, never a cut index; nothing
 * past cap. Each shield takes one line that names it whole.
 */
static void check_index(const __u8 *agent, const struct java_shield *s,
			size_t n, size_t cap)
{
	size_t want_len = expected_index(agent, s, n);
	char *out = buffer(cap);
	int len;

	if (!out)
		return;
	len = java_index_format(agent, s, n, out, cap);
	if (want_len + 1 > cap) {
		if (len != -E2BIG)
			abort();
	} else if (len < 0 || (size_t)len != want_len || out[len] ||
		   memcmp(out, want, want_len)) {
		abort();
	}
	xfree(out, cap);
}

/* A hold reads back as written, for its payload and for no other. */
static void check_hold(const struct java_shield *s)
{
	__u8 other[HASH];
	char line[128];
	__u64 tick;
	int len;

	/* At most 18 digits, which a clock tick since boot never fills. */
	if (!s->held_at || s->held_at > 999999999999999999ULL)
		return;
	len = java_hold_format(s->payload, s->held_at, line, sizeof(line));
	if (len < 0 || java_hold_parse(line, (size_t)len, s->payload, &tick) ||
	    tick != s->held_at)
		abort();
	memcpy(other, s->payload, HASH);
	other[HASH - 1] ^= 1;
	if (java_hold_parse(line, (size_t)len, other, &tick) || tick)
		abort();
}

/* The hold of any bytes is refused or gives a tick; nothing past them is read. */
static void check_hold_reader(const __u8 *data, size_t size, const __u8 *payload)
{
	char *text = buffer(size);
	__u64 tick;

	if (!text)
		return;
	memcpy(text, data, size);
	if (java_hold_parse(text, size, payload, &tick) > 0)
		abort();
	xfree(text, size);
}

/* The line names the agent's jar and the digest, whole, or is refused. */
static void check_options(const __u8 *digest, size_t cap)
{
	char hex[2 * HASH + 1], line[512];
	char *out = buffer(cap);
	size_t want_len = 0;
	int len;

	if (!out)
		return;
	hex_encode(digest, HASH, hex);
	want_add(line, sizeof(line), &want_len,
		 "JAVA_TOOL_OPTIONS=\"${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }"
		 "-javaagent:%s/%s.jar=%u:%s=%s\"\n", JAVA_DIR, JAVA_AGENT_NAME,
		 JAR_AGENT_VERSION, JAVA_AGENTS_PROPERTY, hex);
	len = java_tool_options(hex, out, cap);
	if (want_len + 1 > cap) {
		if (len != -E2BIG)
			abort();
	} else if (len < 0 || (size_t)len != want_len || out[len] ||
		   memcmp(out, line, want_len)) {
		abort();
	}
	xfree(out, cap);
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	static char names[SHIELDS_MAX][UPATCH_NAME_MAX + 1];
	struct java_shield shields[SHIELDS_MAX];
	const __u8 *p, *agent;
	size_t n = 0, cap;

	p = take(&data, &size, 2);
	agent = take(&data, &size, HASH);
	if (!p || !agent)
		return 0;
	if (size)
		check_hold_reader(data, size, agent);
	/* 1 byte to 64 KiB, which reaches past an index of 64 long names. */
	cap = ((size_t)p[0] << 8 | p[1]) + 1;
	while (n < SHIELDS_MAX && (p = take(&data, &size, 1))) {
		const __u8 *name, *payload;
		size_t len = *p % (UPATCH_NAME_MAX + 1);

		name = take(&data, &size, len);
		payload = take(&data, &size, HASH);
		if (!name || !payload)
			break;
		memcpy(names[n], name, len);
		names[n][len] = '\0';
		/* A caller passes only names a upatch can have. */
		if (!upatch_name_valid(names[n]))
			continue;
		shields[n].name = names[n];
		memcpy(shields[n].payload, payload, HASH);
		shields[n].held_at = payload[0] & 1 ? get_le64(payload + 1) : 0;
		check_hold(&shields[n]);
		n++;
	}
	check_index(agent, shields, n, cap);
	check_options(agent, cap);
	return 0;
}

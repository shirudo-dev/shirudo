// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A HotSpot attach listener's answer to an agent load, and the status
 * and memory map lines of the process it came from, all of which the
 * JVM's user controls; and the requests sent to it, for any jar path,
 * options and buffer size.
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"
#include "java_attach_wire.h"
#include "malloc.h"

#include <shirudo/string.h>

static void check_reply(const char *data, size_t size)
{
	struct java_attach_reply r;

	if (java_attach_reply_parse(data, size, &r))
		return;
	if (r.text < data || r.text_len > size ||
	    (size_t)(r.text - data) > size - r.text_len)
		abort();
	if (r.outcome == JAVA_ATTACH_LOADED && r.code)
		abort();
	if ((r.outcome == JAVA_ATTACH_REFUSED || r.outcome == JAVA_ATTACH_AGENT_FAILED) &&
	    !r.code)
		abort();
}

/* A value found is a whole line's: after "key=" and up to a newline, inside the input. */
static void check_property(const char *data, size_t size)
{
	static const char key[] = "shirudo.agent.a";
	size_t key_len = sizeof(key) - 1, len;
	const char *val;

	if (java_attach_property_parse(data, size, key, &val, &len))
		return;
	if (val < data + key_len + 1 || len >= size || (size_t)(val - data) >= size - len)
		abort();
	if (val[len] != '\n' || val[-1] != '=' || memcmp(val - 1 - key_len, key, key_len) ||
	    memchr(val, '\n', len))
		abort();
}

static void check_maps(const char *data, size_t size)
{
	const char *line;
	size_t len;

	for_each_token(line, len, data, size, "\n") {
		if (java_maps_line_is_libjvm(line, len) &&
		    !span_find(line, len, "libjvm.so"))
			abort();
	}
}

/*
 * A load request is the head, the path, '=' and the options when there
 * are any, and a NUL, all within cap; a relative path or one with an
 * '=' is refused, and so is one that does not fit, never cut.
 */
static void check_load_request(const char *path, const char *options, size_t cap)
{
	static const char head[] = "1\0load\0instrument\0false";
	size_t path_len = strlen(path), len;
	char *out = xmalloc(cap);
	int ret;

	if (!out)
		return;
	len = sizeof(head) + path_len + (options ? strlen(options) + 1 : 0) + 1;
	ret = java_attach_load_request(path, options, out, cap);
	if (path[0] != '/' || strchr(path, '=')) {
		if (ret != -EINVAL)
			abort();
	} else if (len > cap) {
		if (ret != -E2BIG)
			abort();
	} else if (ret < 0 || (size_t)ret != len || memcmp(out, head, sizeof(head)) ||
		   memcmp(out + sizeof(head), path, path_len) ||
		   (options && (out[sizeof(head) + path_len] != '=' ||
				strcmp(out + sizeof(head) + path_len + 1, options))) ||
		   out[len - 1]) {
		abort();
	}
	xfree(out, cap);
}

/* The properties request whole, or refused when it does not fit. */
static void check_properties_request(size_t cap)
{
	static const char want[] = "1\0properties\0\0\0";
	char *out = xmalloc(cap);
	int ret;

	if (!out)
		return;
	ret = java_attach_properties_request(out, cap);
	if (sizeof(want) > cap ? ret != -E2BIG :
	    ret != (int)sizeof(want) || memcmp(out, want, sizeof(want)))
		abort();
	xfree(out, cap);
}

/*
 * The first two bytes give a buffer size, the third whether there are
 * options, and the rest the path, up to a NUL, and the options after it.
 */
static void check_requests(const __u8 *data, size_t size)
{
	const char *rest, *nul;
	char *path, *options = NULL;
	size_t cap, path_len;

	if (size < 3)
		return;
	cap = ((size_t)data[0] << 8 | data[1]) + 1;
	rest = (const char *)data + 3;
	size -= 3;
	nul = memchr(rest, '\0', size);
	path_len = nul ? (size_t)(nul - rest) : size;
	path = xstrndup(rest, path_len);
	if (!path)
		return;
	if (data[2] & 1) {
		size_t off = nul ? path_len + 1 : size;

		options = xstrndup(rest + off, size - off);
		if (!options) {
			xstrfree(path);
			return;
		}
	}
	check_load_request(path, options, cap);
	check_properties_request(cap);
	xstrfree(options);
	xstrfree(path);
}

/*
 * What parses points only into the input, a load that succeeded has no
 * code and a failure has one, a property's value is a whole line's, a
 * status names a PID, a map line taken for a JVM's names libjvm.so, and
 * a request is whole within its buffer or refused.
 */
int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	const char *text = (const char *)data;
	struct java_proc_status st;

	check_reply(text, size);
	check_property(text, size);
	if (!java_proc_status_parse(text, size, &st) && !st.nspid)
		abort();
	check_maps(text, size);
	check_requests(data, size);
	return 0;
}

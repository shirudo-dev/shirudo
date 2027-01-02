// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "curl.h"
#include "io.h"

void curl_slist_free_sensitive(struct curl_slist *headers)
{
	struct curl_slist *entry, *next;

	for (entry = headers; entry; entry = next) {
		next = entry->next;
		if (entry->data)
			memzero_explicit(entry->data, strlen(entry->data) + 1);
	}
	curl_slist_free_all(headers);
}

size_t curl_sink_buffer_write(char *data, size_t size, size_t count,
			      void *ctx)
{
	struct curl_sink_buffer *sink = ctx;
	size_t bytes;

	if (check_mul_overflow(size, count, &bytes) ||
	    bytes > sink->cap - sink->len) {
		sink->too_big = true;
		return 0;
	}
	memcpy(sink->buf + sink->len, data, bytes);
	sink->len += bytes;
	return bytes;
}

size_t curl_sink_fd_write(char *data, size_t size, size_t count, void *ctx)
{
	struct curl_sink_fd *sink = ctx;
	size_t bytes;
	int ret;

	if (check_mul_overflow(size, count, &bytes) ||
	    bytes > sink->limit - sink->written) {
		sink->err = -EFBIG;
		return 0;
	}
	ret = write_complete(sink->fd, data, bytes);
	if (ret) {
		sink->err = ret;
		return 0;
	}
	sink->written += bytes;
	return bytes;
}

/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * libcurl helpers: header lists scrubbed before they are freed, and the
 * write callbacks that cap what a transfer receives.
 */

#ifndef SHIRUDO_CURL_H
#define SHIRUDO_CURL_H

#include <stdbool.h>
#include <stddef.h>
#include <curl/curl.h>
#include <linux/types.h>

/* Scrub copied headers before libcurl frees their list. */
void curl_slist_free_sensitive(struct curl_slist *headers);

/*
 * CURLOPT_WRITEFUNCTION for a reply held in buf, at most cap bytes, with
 * the sink as CURLOPT_WRITEDATA. A longer reply ends the transfer with
 * CURLE_WRITE_ERROR and sets too_big. len counts the bytes held; nothing
 * terminates them.
 */
struct curl_sink_buffer {
	char	*buf;
	size_t	cap;
	size_t	len;
	bool	too_big;
};

size_t curl_sink_buffer_write(char *data, size_t size, size_t count,
			      void *ctx);

/*
 * CURLOPT_WRITEFUNCTION for a body written to fd, at most limit bytes. A
 * longer body, or a write that fails, ends the transfer with
 * CURLE_WRITE_ERROR and leaves -EFBIG or the write's error in err.
 * written counts the bytes written.
 */
struct curl_sink_fd {
	int	fd;
	int	err;
	__u64	limit;
	__u64	written;
};

size_t curl_sink_fd_write(char *data, size_t size, size_t count, void *ctx);

#endif /* SHIRUDO_CURL_H */

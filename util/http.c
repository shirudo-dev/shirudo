// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * One JSON request to an HTTPS service, with a reply of bounded size.
 */

#include <errno.h>
#include <curl/curl.h>

#include <shirudo/string.h>

#include "curl.h"
#include "http.h"
#include "malloc.h"

#define HTTP_CONNECT_SECONDS	10L
#define HTTP_TOTAL_SECONDS	30L

static int transfer_error(CURLcode result, const struct curl_sink_buffer *sink)
{
	if (sink->too_big)
		return -EFBIG;
	switch (result) {
	case CURLE_OK:
		return 0;
	case CURLE_UNSUPPORTED_PROTOCOL:
		return -EPROTONOSUPPORT;
	case CURLE_OPERATION_TIMEDOUT:
		return -ETIMEDOUT;
	case CURLE_OUT_OF_MEMORY:
		return -ENOMEM;
	default:
		return -EHOSTUNREACH;
	}
}

static int post(CURL *curl, struct curl_slist *headers, const char *url,
		struct tls_ca *ca, const char *body, size_t len,
		struct http_reply *reply)
{
	struct curl_sink_buffer sink = { .buf = reply->body, .cap = reply->cap };
	long status = 0;
	CURLcode result;
	int ret;

	ret = tls_curl_policy(curl, ca);
	if (ret)
		return ret;
	if (curl_easy_setopt(curl, CURLOPT_URL, url) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https") != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE,
			     (curl_off_t)len) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_USERAGENT, "shirudo") != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT,
			     HTTP_CONNECT_SECONDS) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_TIMEOUT,
			     HTTP_TOTAL_SECONDS) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION,
			     curl_sink_buffer_write) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink) != CURLE_OK)
		return -EINVAL;
	result = curl_easy_perform(curl);
	ret = transfer_error(result, &sink);
	if (ret)
		return ret;
	reply->len = sink.len;
	if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE,
			      &status) != CURLE_OK)
		return -EHOSTUNREACH;
	reply->status = (int)status;
	return 0;
}

int http_post_json(const char *url, struct tls_ca *ca, const char *body,
		   size_t len, size_t max, struct http_reply *reply)
{
	struct curl_slist *headers;
	CURL *curl;
	int ret;

	*reply = (struct http_reply){};
	if (!max || len > (size_t)INT32_MAX)
		return -EINVAL;
	reply->body = xmalloc(max);
	if (!reply->body)
		return -ENOMEM;
	reply->cap = max;
	headers = curl_slist_append(NULL, "Content-Type: application/json");
	if (!headers)
		return -ENOMEM;
	curl = curl_easy_init();
	if (!curl) {
		curl_slist_free_sensitive(headers);
		return -ENOMEM;
	}
	ret = post(curl, headers, url, ca, body, len, reply);
	curl_easy_cleanup(curl);
	curl_slist_free_sensitive(headers);
	if (ret)
		reply->len = 0;
	return ret;
}

void http_reply_free(struct http_reply *reply)
{
	xfree(reply->body, reply->cap);
	*reply = (struct http_reply){};
}

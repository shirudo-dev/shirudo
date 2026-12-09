// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * One JSON request to an HTTPS service, with a reply of bounded size.
 */

#include <errno.h>
#include <curl/curl.h>

#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "curl.h"
#include "http.h"
#include "malloc.h"

#define HTTP_CONNECT_SECONDS	10L
#define HTTP_TOTAL_SECONDS	30L

struct http_transfer {
	struct http_reply	*reply;
	bool			too_big;
};

static size_t reply_write(char *data, size_t size, size_t count, void *ctx)
{
	struct http_transfer *transfer = ctx;
	struct http_reply *reply = transfer->reply;
	size_t bytes;

	if (check_mul_overflow(size, count, &bytes) ||
	    bytes > reply->cap - reply->len) {
		transfer->too_big = true;
		return 0;
	}
	memcpy(reply->body + reply->len, data, bytes);
	reply->len += bytes;
	return bytes;
}

static int transfer_error(CURLcode result, const struct http_transfer *transfer)
{
	if (transfer->too_big)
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

/* How libcurl sends the method, with the body where there is one. */
static int request_method(CURL *curl, const struct http_request *request)
{
	const char *method = request->method;
	bool sends = !strcmp(method, "POST") || !strcmp(method, "PUT");
	bool known = sends || !strcmp(method, "GET") ||
		     !strcmp(method, "DELETE");
	const char *body = request->body;
	size_t len = body ? request->len : 0;

	if (!known)
		return -EINVAL;
	/*
	 * A POST or a PUT of nothing still says Content-Length: 0, which
	 * a proxy may require of it (411).
	 */
	if (!body && sends)
		body = "";
	if (!body) {
		if (curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L) != CURLE_OK)
			return -EINVAL;
	} else if (curl_easy_setopt(curl, CURLOPT_POSTFIELDS,
				    body) != CURLE_OK ||
		   curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE,
				    (curl_off_t)len) != CURLE_OK) {
		return -EINVAL;
	}
	if (curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method) != CURLE_OK)
		return -EINVAL;
	return 0;
}

static int perform(CURL *curl, struct curl_slist *headers,
		   const struct http_request *request,
		   struct http_transfer *transfer)
{
	long status = 0;
	CURLcode result;
	int ret;

	ret = tls_curl_policy(curl, request->ca);
	if (!ret)
		ret = request_method(curl, request);
	if (ret)
		return ret;
	if (curl_easy_setopt(curl, CURLOPT_URL, request->url) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https") != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_USERAGENT, "shirudo") != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT,
			     HTTP_CONNECT_SECONDS) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_TIMEOUT, request->timeout_s ?
			     (long)request->timeout_s :
			     HTTP_TOTAL_SECONDS) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION,
			     reply_write) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_WRITEDATA, transfer) != CURLE_OK)
		return -EINVAL;
	result = curl_easy_perform(curl);
	ret = transfer_error(result, transfer);
	if (ret)
		return ret;
	if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE,
			      &status) != CURLE_OK)
		return -EHOSTUNREACH;
	transfer->reply->status = (int)status;
	return 0;
}

/* headers with line added, or NULL, with headers freed, when memory fails. */
static struct curl_slist *header_add(struct curl_slist *headers,
				     const char *line)
{
	struct curl_slist *added = curl_slist_append(headers, line);

	if (!added)
		curl_slist_free_sensitive(headers);
	return added;
}

/* The headers of request, or NULL when memory or the bearer's size fail. */
static struct curl_slist *request_headers(const struct http_request *request)
{
	struct curl_slist *headers;
	char *bearer;

	headers = curl_slist_append(NULL, request->form ?
			"Content-Type: application/x-www-form-urlencoded" :
			"Content-Type: application/json");
	if (headers && request->header)
		headers = header_add(headers, request->header);
	if (!headers || !request->bearer)
		return headers;
	bearer = xasprintf("Authorization: Bearer %s", request->bearer);
	if (!bearer) {
		curl_slist_free_sensitive(headers);
		return NULL;
	}
	headers = header_add(headers, bearer);
	xstrfree(bearer);
	return headers;
}

int http_request(const struct http_request *request, size_t max,
		 struct http_reply *reply)
{
	struct http_transfer transfer = { .reply = reply };
	struct curl_slist *headers;
	CURL *curl;
	int ret;

	*reply = (struct http_reply){};
	if (!max || request->len > (size_t)INT32_MAX)
		return -EINVAL;
	reply->body = xmalloc(max);
	if (!reply->body)
		return -ENOMEM;
	reply->cap = max;
	headers = request_headers(request);
	if (!headers)
		return -ENOMEM;
	curl = curl_easy_init();
	if (!curl) {
		curl_slist_free_sensitive(headers);
		return -ENOMEM;
	}
	ret = perform(curl, headers, request, &transfer);
	curl_easy_cleanup(curl);
	curl_slist_free_sensitive(headers);
	if (ret)
		reply->len = 0;
	return ret;
}

int http_post_json(const char *url, struct tls_ca *ca, const char *body,
		   size_t len, size_t max, struct http_reply *reply)
{
	struct http_request request = {
		.method = "POST", .url = url, .ca = ca,
		.body = body, .len = len,
	};

	return http_request(&request, max, reply);
}

void http_reply_free(struct http_reply *reply)
{
	xfree(reply->body, reply->cap);
	*reply = (struct http_reply){};
}

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The calls to an enrollment service, under the authority and the URL
 * the settings name.
 */

#include <errno.h>
#include <string.h>

#include <shirudo/string.h>

#include "enroll_service.h"
#include "image_config.h"
#include "keys.h"
#include "log.h"

static const char *const failure_names[] = {
	[ENROLL_AGAIN]		= "enroll_unreachable",
	[ENROLL_NOT_READY]	= "enroll_not_ready",
	[ENROLL_UNREACHABLE]	= "enroll_unreachable",
	[ENROLL_REFUSED]	= "enroll_refused",
	[ENROLL_PROTOCOL]	= "enroll_protocol",
};

int enroll_fail(const struct enroll_service *service,
		enum enroll_failure failure, const char *why)
{
	pr_err("%s: %s (%s)", service->who, why, failure_names[failure]);
	return failure;
}

int enroll_fail_detail(const struct enroll_service *service,
		       enum enroll_failure failure, const char *why,
		       const char *detail)
{
	pr_err("%s: %s: %s (%s)", service->who, why, detail,
	       failure_names[failure]);
	return failure;
}

static const char *read_from(void)
{
	return image_config_active() ? " from the config image" : "";
}

int enroll_service_open(struct enroll_service *service)
{
	const char *ca = service->cfg->enroll_ca_file;
	int ret;

	service->authority = (struct cert){};
	service->ca = (struct tls_ca){ .cert = &service->authority };
	if (!ca[0])
		return 0;
	ret = keys_read_authority(ca, &service->authority);
	if (ret)
		pr_err("%s: enroll.ca_file %s cannot be read%s: %s",
		       service->who, ca, read_from(), strerror(-ret));
	return ret;
}

void enroll_service_close(struct enroll_service *service)
{
	tls_ca_cleanup(&service->ca);
	cert_free(&service->authority);
}

static int service_url(const char *base, const char *path, char *url,
		       size_t size)
{
	size_t len = strlen(base);

	while (len && base[len - 1] == '/')
		len--;
	return strsprintf(url, size, "%.*s%s", (int)len, base, path);
}

/* What a status other than 200 means, printed unless it is a refusal. */
static int status_failure(const struct enroll_service *service,
			  const char *url, int status)
{
	switch (status) {
	case 403:
	case 409:
	case 410:
		return ENROLL_REFUSED;
	case 400:
	case 413:
		pr_err("%s: %s: the service did not take the message, HTTP %d (%s)",
		       service->who, url, status,
		       failure_names[ENROLL_PROTOCOL]);
		return ENROLL_PROTOCOL;
	default:
		pr_err("%s: %s: HTTP %d (%s)", service->who, url, status,
		       failure_names[ENROLL_UNREACHABLE]);
		return ENROLL_UNREACHABLE;
	}
}

int enroll_service_post(struct enroll_service *service, const char *path,
			const char *body, size_t len, size_t max,
			struct http_reply *reply)
{
	const struct config *cfg = service->cfg;
	char url[ENROLL_URL_MAX + 32];
	int ret;

	*reply = (struct http_reply){};
	if (service_url(cfg->enroll_url, path, url, sizeof(url)) < 0)
		return enroll_fail(service, ENROLL_PROTOCOL,
				   "enroll.url is too long");
	ret = http_post_json(url, cfg->enroll_ca_file[0] ? &service->ca : NULL,
			     body, len, max, reply);
	if (ret == -EFBIG)
		return enroll_fail(service, ENROLL_PROTOCOL,
				   "the service's reply is larger than its limit");
	if (ret)
		return enroll_fail_detail(service, ENROLL_UNREACHABLE, url,
					  strerror(-ret));
	return reply->status == 200 ? ENROLL_OK :
	       status_failure(service, url, reply->status);
}

int enroll_tenant_read(const struct enroll_service *service,
		       char token[TENANT_TOKEN_SIZE])
{
	const char *path = service->cfg->tenant_token_file;
	int ret;

	token[0] = '\0';
	if (!path[0])
		return 0;
	ret = tenant_token_read(path, token);
	if (ret)
		pr_err("%s: tenant.token_file %s cannot be read%s: %s",
		       service->who, path, read_from(),
		       ret == -EINVAL ? "it holds no tenant token" :
		       strerror(-ret));
	return ret;
}

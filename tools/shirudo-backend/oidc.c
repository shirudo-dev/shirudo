// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Tokens from an OpenID Connect provider by the OAuth 2.0 device
 * authorization grant of RFC 8628: the user approves in a browser on
 * any device, and this host never sees a password.
 */

#include <errno.h>
#include <string.h>
#include <time.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "oidc.h"
#include "util/crypto.h"
#include "util/http.h"
#include "util/log.h"

/* A discovery document of a large provider is about 4 KiB. */
#define REPLY_MAX		(64u * 1024u)
#define FORM_MAX		(2u * ISSUER_TOKEN_SIZE)
#define DISCOVERY_PATH		"/.well-known/openid-configuration"
#define DEVICE_GRANT		"urn:ietf:params:oauth:grant-type:device_code"
/* RFC 8628, 3.5: what a provider that says slow_down adds to the interval. */
#define INTERVAL_STEP		5u

/* The body of a request to an OAuth 2.0 endpoint. */
struct form {
	char	text[FORM_MAX] __sensitive;
	size_t	len;
	bool	cut;
};

static bool is_unreserved(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' ||
	       c == '~';
}

static void form_byte(struct form *form, char c)
{
	if (form->len + 1 >= sizeof(form->text))
		form->cut = true;
	else
		form->text[form->len++] = c;
}

static void form_add(struct form *form, const char *key, const char *value)
{
	static const char hex[] = "0123456789ABCDEF";
	size_t i;

	if (form->len)
		form_byte(form, '&');
	for (i = 0; key[i]; i++)
		form_byte(form, key[i]);
	form_byte(form, '=');
	for (i = 0; value[i]; i++) {
		__u8 c = (__u8)value[i];

		if (is_unreserved(value[i])) {
			form_byte(form, value[i]);
			continue;
		}
		form_byte(form, '%');
		form_byte(form, hex[c >> 4]);
		form_byte(form, hex[c & 0xf]);
	}
}

static const char *unanswered(int err)
{
	switch (err) {
	case -EPROTONOSUPPORT:
		return "its URL is not an https URL";
	case -EFBIG:
		return "its reply is larger than a reply may be";
	case -ETIMEDOUT:
		return "it did not answer in time";
	case -EHOSTUNREACH:
		return "it did not answer, or its certificate is not trusted";
	default:
		return strerror(-err);
	}
}

/* A GET of url, or with form a POST of it, at the provider. */
static int provider_ask(const char *command,
			const struct oidc_provider *provider, const char *url,
			const struct form *form, struct http_reply *reply)
{
	struct tls_ca ca = { .path = provider->ca_file };
	struct http_request request = {
		.method = form ? "POST" : "GET",
		.url = url,
		.ca = provider->ca_file ? &ca : NULL,
		.body = form ? form->text : NULL,
		.len = form ? form->len : 0,
		.form = !!form,
	};
	int ret;

	if (form && form->cut) {
		pr_err("%s: the request to the provider at %s does not fit", command,
		       provider->issuer);
		return -E2BIG;
	}
	ret = http_request(&request, REPLY_MAX, reply);
	tls_ca_cleanup(&ca);
	if (ret)
		pr_err("%s: the provider at %s gave no reply: %s", command, url,
		       unanswered(ret));
	return ret;
}

static int discover(const char *command, const struct oidc_provider *provider,
		    struct oidc_endpoints *endpoints)
{
	char url[OIDC_URL_SIZE + sizeof(DISCOVERY_PATH)];
	struct http_reply reply = {};
	int ret;

	if (!oidc_url_is_https(provider->issuer) ||
	    strsprintf(url, sizeof(url), "%s" DISCOVERY_PATH,
		       provider->issuer) < 0) {
		pr_err("%s: the provider %s is not an https URL of at most %u bytes",
		       command, provider->issuer, OIDC_URL_SIZE - 1);
		return -EINVAL;
	}
	ret = provider_ask(command, provider, url, NULL, &reply);
	if (!ret && reply.status != 200) {
		pr_err("%s: the provider has no configuration at %s: status %d",
		       command, url, reply.status);
		ret = -ENOENT;
	} else if (!ret) {
		ret = oidc_parse_discovery(reply.body, reply.len,
					   provider->issuer, endpoints);
		if (ret)
			pr_err("%s: the configuration at %s does not name %s as its issuer with a device authorization endpoint and a token endpoint",
			       command, url, provider->issuer);
	}
	http_reply_free(&reply);
	return ret;
}

static int ask_grant(const char *command, const struct oidc_provider *provider,
		     const struct oidc_endpoints *endpoints,
		     struct oidc_grant *grant)
{
	struct http_reply reply = {};
	struct form form = {};
	int ret;

	form_add(&form, "client_id", provider->client_id);
	if (provider->scope && provider->scope[0])
		form_add(&form, "scope", provider->scope);
	ret = provider_ask(command, provider, endpoints->device, &form,
			   &reply);
	if (!ret && reply.status != 200) {
		pr_err("%s: the provider refused the client %s a device code with status %d",
		       command, provider->client_id, reply.status);
		ret = -EACCES;
	} else if (!ret) {
		ret = oidc_parse_grant(reply.body, reply.len, grant);
		if (ret)
			pr_err("%s: the provider's answer to the device authorization request is not one",
			       command);
	}
	http_reply_free(&reply);
	return ret;
}

/* One request to the token endpoint; what oidc_parse_tokens() returns. */
static int ask_tokens(const char *command,
		      const struct oidc_provider *provider,
		      const struct oidc_endpoints *endpoints, struct form *form,
		      struct oidc_tokens *tokens)
{
	struct http_reply reply = {};
	int ret;

	ret = provider_ask(command, provider, endpoints->token, form, &reply);
	if (!ret)
		ret = oidc_parse_tokens(reply.status, reply.body, reply.len,
					tokens);
	else
		ret = -EIO;
	http_reply_free(&reply);
	memzero_explicit(form, sizeof(*form));
	return ret;
}

static void wait_seconds(__u64 seconds)
{
	struct timespec pause = { .tv_sec = (time_t)seconds };

	while (nanosleep(&pause, &pause) && errno == EINTR)
		;
}

/* Poll until the user approved, refused, or let the code expire. */
static int poll_tokens(const char *command,
		       const struct oidc_provider *provider,
		       const struct oidc_endpoints *endpoints,
		       const struct oidc_grant *grant,
		       struct oidc_tokens *tokens)
{
	__u64 interval = grant->interval, waited = 0;
	struct form form;
	int ret;

	for (;;) {
		wait_seconds(interval);
		waited += interval;
		memzero_explicit(&form, sizeof(form));
		form_add(&form, "grant_type", DEVICE_GRANT);
		form_add(&form, "device_code", grant->device_code);
		form_add(&form, "client_id", provider->client_id);
		ret = ask_tokens(command, provider, endpoints, &form, tokens);
		if (ret == -EBUSY)
			interval = min(interval + INTERVAL_STEP,
				       OIDC_INTERVAL_MAX);
		if (ret != -EAGAIN && ret != -EBUSY)
			return ret;
		if (waited >= grant->expires_in)
			return -ETIMEDOUT;
	}
}

int oidc_login(const char *command, const struct oidc_provider *provider,
	       struct oidc_tokens *tokens)
{
	struct oidc_endpoints endpoints;
	struct oidc_grant grant = {};
	int ret;

	memzero_explicit(tokens, sizeof(*tokens));
	ret = discover(command, provider, &endpoints);
	if (!ret)
		ret = ask_grant(command, provider, &endpoints, &grant);
	if (ret) {
		memzero_explicit(&grant, sizeof(grant));
		return ret;
	}
	if (grant.verification_uri_complete[0])
		pr_info("%s: to log in, open %s in a browser, or open %s and enter the code %s",
			command, grant.verification_uri_complete,
			grant.verification_uri, grant.user_code);
	else
		pr_info("%s: to log in, open %s in a browser and enter the code %s",
			command, grant.verification_uri, grant.user_code);
	ret = poll_tokens(command, provider, &endpoints, &grant, tokens);
	memzero_explicit(&grant, sizeof(grant));
	if (ret == -EACCES)
		pr_err("%s: the provider refused the login", command);
	else if (ret == -ETIMEDOUT)
		pr_err("%s: the code expired before the login was approved",
		       command);
	else if (ret == -EINVAL)
		pr_err("%s: the provider's answer to the token request is not one, or its token is larger than the %u bytes a service takes",
		       command, ISSUER_TOKEN_MAX);
	return ret;
}

int oidc_refresh(const char *command, const struct oidc_provider *provider,
		 const char *refresh, struct oidc_tokens *tokens)
{
	struct oidc_endpoints endpoints;
	struct form form = {};
	int ret;

	memzero_explicit(tokens, sizeof(*tokens));
	ret = discover(command, provider, &endpoints);
	if (ret)
		return ret;
	form_add(&form, "grant_type", "refresh_token");
	form_add(&form, "refresh_token", refresh);
	form_add(&form, "client_id", provider->client_id);
	if (provider->scope && provider->scope[0])
		form_add(&form, "scope", provider->scope);
	ret = ask_tokens(command, provider, &endpoints, &form, tokens);
	if (ret == -EINVAL || ret == -EAGAIN || ret == -EBUSY) {
		pr_err("%s: the provider's answer to the refresh of the token is not one",
		       command);
		return -EINVAL;
	}
	if (!ret && !tokens->refresh[0] &&
	    strscpy(tokens->refresh, refresh, sizeof(tokens->refresh)) < 0)
		ret = -EINVAL;
	return ret;
}

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Getting, keeping and renewing a node token. Nothing runs in the
 * background: a command that needs the token looks at its age first.
 */

#include <errno.h>
#include <string.h>
#include <time.h>

#include <shirudo/string.h>

#include "enroll.h"
#include "log.h"
#include "node_session.h"
#include "seal.h"

#define ENROLL_PATH	"/v1/node/enroll"
#define RENEW_PATH	"/v1/node/renew"
#define ANSWER_PATH	"/v1/node/answer"

bool node_token_configured(const struct config *cfg)
{
	return !strcmp(cfg->enroll_provider, "token");
}

/* Seconds since boot, suspended ones included. */
static __u64 boot_seconds(void)
{
	struct timespec now = {};

	clock_gettime(CLOCK_BOOTTIME, &now);
	return (__u64)now.tv_sec;
}

/*
 * The reason of a refusal, in result. ENROLL_AGAIN for a lost session,
 * and nothing printed for an unknown key, which a renewal enrolls.
 */
static int refusal(const struct enroll_service *service,
		   const struct http_reply *reply, struct node_result *result)
{
	if (node_result_parse(reply->body, reply->len, result) ||
	    result->issued)
		return enroll_fail(service, ENROLL_PROTOCOL,
				   "the service refused without a result");
	if (result->reason == NODE_REASON_EXPIRED)
		return ENROLL_AGAIN;
	if (result->reason == NODE_REASON_UNKNOWN)
		return ENROLL_REFUSED;
	return enroll_fail_detail(service, ENROLL_REFUSED,
				  "the service refused",
				  node_reason_name(result->reason));
}

static int ask(struct enroll_service *service, const char *path,
	       const char *body, size_t len, struct node_challenge *challenge,
	       struct node_result *result)
{
	struct http_reply reply;
	int ret;

	ret = enroll_service_post(service, path, body, len, NODE_RESULT_MAX,
				  &reply);
	if (ret == ENROLL_REFUSED)
		ret = refusal(service, &reply, result);
	else if (!ret && node_challenge_parse(reply.body, reply.len, challenge))
		ret = enroll_fail(service, ENROLL_PROTOCOL,
				  "the service's reply is no challenge");
	http_reply_free(&reply);
	return ret;
}

static int answer(struct enroll_service *service, const struct node_key *key,
		  enum node_purpose purpose,
		  const struct node_challenge *challenge,
		  struct node_result *result)
{
	char body[NODE_REQUEST_MAX];
	struct http_reply reply;
	size_t len;
	int ret;

	if (node_answer_emit(key, purpose, challenge, body, sizeof(body), &len))
		return enroll_fail(service, ENROLL_PROTOCOL,
				   "the node key signed no answer");
	ret = enroll_service_post(service, ANSWER_PATH, body, len,
				  NODE_RESULT_MAX, &reply);
	if (ret == ENROLL_REFUSED)
		ret = refusal(service, &reply, result);
	else if (!ret && (node_result_parse(reply.body, reply.len, result) ||
			  !result->issued))
		ret = enroll_fail(service, ENROLL_PROTOCOL,
				  "the service's reply is no result");
	http_reply_free(&reply);
	return ret;
}

static int exchange_once(struct enroll_service *service,
			 const struct node_key *key, const char *tenant_token,
			 struct node_result *result)
{
	enum node_purpose purpose = tenant_token ? NODE_ENROLL : NODE_RENEW;
	char body[NODE_REQUEST_MAX] __sensitive;
	struct node_challenge challenge;
	size_t len;
	int ret;

	if (tenant_token)
		ret = node_enroll_emit(key, tenant_token, body, sizeof(body),
				       &len);
	else
		ret = node_renew_emit(key->id, body, sizeof(body), &len);
	if (ret)
		ret = enroll_fail(service, ENROLL_PROTOCOL,
				  "the request does not fit its limit");
	else
		ret = ask(service, tenant_token ? ENROLL_PATH : RENEW_PATH,
			  body, len, &challenge, result);
	memzero_explicit(body, sizeof(body));
	return ret ? ret : answer(service, key, purpose, &challenge, result);
}

/* A token that cannot be written is still good for this command. */
static void token_keep(const struct enroll_service *service,
		       const struct node_key *key, __u64 asked,
		       const struct node_result *result)
{
	struct node_token token = {
		.asked = asked,
		.life = result->expires_in,
	};
	int ret;

	memcpy(token.key_id, key->id, sizeof(token.key_id));
	memcpy(token.url, service->cfg->enroll_url, sizeof(token.url));
	memcpy(token.token, result->token, sizeof(token.token));
	ret = node_token_write(&token);
	memzero_explicit(&token, sizeof(token));
	if (ret)
		pr_warn("%s: %s was not written: %s", service->who,
			NODE_TOKEN_PATH, strerror(-ret));
}

/*
 * A token for a signature of key: enrolling it with tenant_token, or
 * renewing without. It is kept at NODE_TOKEN_PATH.
 */
static int exchange(struct enroll_service *service, const struct node_key *key,
		    const char *tenant_token, struct node_result *result)
{
	__u64 asked = boot_seconds();
	int ret;

	ret = exchange_once(service, key, tenant_token, result);
	if (ret == ENROLL_AGAIN) {
		asked = boot_seconds();
		ret = exchange_once(service, key, tenant_token, result);
	}
	if (ret == ENROLL_AGAIN)
		ret = enroll_fail(service, ENROLL_UNREACHABLE,
				  "the service lost the session twice");
	if (ret)
		return ret;
	token_keep(service, key, asked, result);
	return ENROLL_OK;
}

static int marker_write(const struct enroll_service *service,
			const struct node_key *key,
			const struct node_result *result)
{
	struct enroll_marker marker = { .by_node_key = true };
	char text[ENROLL_MARKER_MAX + 1];
	size_t len;
	int ret;

	memcpy(marker.node_key, key->id, sizeof(marker.node_key));
	memcpy(marker.node_id, result->node_id, sizeof(marker.node_id));
	memcpy(marker.url, service->cfg->enroll_url, sizeof(marker.url));
	ret = enroll_marker_emit(&marker, text, sizeof(text), &len);
	if (!ret)
		ret = seal_write_file(ENROLL_MARKER_PATH, text, len, 0644);
	if (ret)
		pr_err("%s: enrolled, but %s was not written: %s", service->who,
		       ENROLL_MARKER_PATH, strerror(-ret));
	return ret;
}

static int enroll_key(struct enroll_service *service,
		      const struct node_key *key, const char *tenant_token,
		      struct node_result *result)
{
	int ret;

	ret = exchange(service, key, tenant_token, result);
	if (ret == ENROLL_REFUSED && result->reason == NODE_REASON_UNKNOWN)
		return enroll_fail(service, ENROLL_PROTOCOL,
				   "the service does not know the key it enrolls");
	if (!ret && marker_write(service, key, result))
		return ENROLL_NOT_READY;
	return ret;
}

enum enroll_failure node_session_enroll(struct enroll_service *service,
					const struct node_key *key,
					const char *tenant_token,
					char node_id[NODE_ID_MAX + 1])
{
	struct node_result result = {};
	int ret;

	ret = enroll_key(service, key, tenant_token, &result);
	if (!ret)
		memcpy(node_id, result.node_id, sizeof(result.node_id));
	memzero_explicit(&result, sizeof(result));
	return ret;
}

static int enroll_again(struct enroll_service *service,
			const struct node_key *key, struct node_result *result)
{
	char tenant_token[TENANT_TOKEN_SIZE] __sensitive;
	int ret;

	pr_info("%s: the service does not know this node's key; enrolling it again",
		service->who);
	if (enroll_tenant_read(service, tenant_token))
		ret = ENROLL_NOT_READY;
	else
		ret = enroll_key(service, key, tenant_token, result);
	memzero_explicit(tenant_token, sizeof(tenant_token));
	return ret;
}

static int renew(const struct config *cfg, const char *who,
		 const struct node_key *key, char token[NODE_TOKEN_SIZE])
{
	struct enroll_service service = { .who = who, .cfg = cfg };
	struct node_result result = {};
	int ret;

	ret = enroll_service_open(&service) ? ENROLL_NOT_READY : ENROLL_OK;
	if (!ret)
		ret = exchange(&service, key, NULL, &result);
	if (ret == ENROLL_REFUSED && result.reason == NODE_REASON_UNKNOWN)
		ret = enroll_again(&service, key, &result);
	enroll_service_close(&service);
	if (!ret)
		memcpy(token, result.token, sizeof(result.token));
	memzero_explicit(&result, sizeof(result));
	return ret;
}

/* The age of the kept token, expired for one of another key or service. */
static enum node_token_age kept_token(const struct config *cfg,
				      const struct node_key *key,
				      struct node_token *kept)
{
	if (node_token_read(kept) ||
	    memcmp(kept->key_id, key->id, sizeof(key->id)) ||
	    strcmp(kept->url, cfg->enroll_url))
		return NODE_TOKEN_EXPIRED;
	return node_token_age(kept, boot_seconds());
}

static int token_for_key(const struct config *cfg, const char *who,
			 const struct node_key *key, bool refused,
			 char token[NODE_TOKEN_SIZE])
{
	enum node_token_age age;
	struct node_token kept;
	int ret = ENROLL_OK;

	age = refused ? NODE_TOKEN_EXPIRED : kept_token(cfg, key, &kept);
	if (age != NODE_TOKEN_FRESH)
		ret = renew(cfg, who, key, token);
	if (age == NODE_TOKEN_FRESH ||
	    (age == NODE_TOKEN_RENEW && ret && ret != ENROLL_REFUSED)) {
		memcpy(token, kept.token, sizeof(kept.token));
		ret = ENROLL_OK;
	}
	memzero_explicit(&kept, sizeof(kept));
	return ret == ENROLL_REFUSED ? -EACCES : ret ? -EIO : 0;
}

int node_session_token(const struct config *cfg, const char *who, bool refused,
		       char token[NODE_TOKEN_SIZE])
{
	struct node_key key;
	int ret;

	memzero_explicit(token, NODE_TOKEN_SIZE);
	if (!cfg->enroll_valid) {
		pr_err("%s: the enroll.* settings are invalid; see shirudo config",
		       who);
		return -EINVAL;
	}
	ret = node_key_load(&key);
	if (ret == -ENOENT)
		pr_err("%s: this node has no node key yet; shirudo attest enroll makes it",
		       who);
	else if (ret)
		pr_err("%s: the node key %s cannot be read: %s", who,
		       NODE_KEY_PATH, strerror(-ret));
	if (ret)
		return ret;
	ret = token_for_key(cfg, who, &key, refused, token);
	node_key_clear(&key);
	return ret;
}

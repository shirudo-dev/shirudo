/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The node token: the messages that get a target one for a signature of
 * its node key, and the copy it keeps for the boot.
 */

#ifndef SHIRUDO_NODE_TOKEN_H
#define SHIRUDO_NODE_TOKEN_H

#include <stdbool.h>
#include <stddef.h>

#include "config.h"
#include "node_key.h"
#include "paths.h"
#include "tenant.h"

#define NODE_TOKEN_MAX		4096
#define NODE_TOKEN_SIZE		(NODE_TOKEN_MAX + 1)
/* What a service may give a token to live, in seconds. */
#define NODE_TOKEN_LIFE_MIN	60
#define NODE_TOKEN_LIFE_MAX	86400

#define NODE_NONCE_LEN		32
#define NODE_SESSION_MAX	1024
#define NODE_ID_MAX		255

/* Bodies: an answer holds a signature of 6172 characters of base64. */
#define NODE_REQUEST_MAX	(8 * 1024)
#define NODE_CHALLENGE_MAX	(2 * 1024)
#define NODE_RESULT_MAX		(8 * 1024)

#define NODE_TOKEN_PATH		RUN_DIR "/node-token"
#define NODE_TOKEN_FILE_MAX	\
	(2 * NODE_KEY_ID_LEN + 1 + ENROLL_URL_MAX + 2 * 21 + NODE_TOKEN_MAX + 1)

/* What the node key signs a nonce for: one is never taken for the other. */
enum node_purpose {
	NODE_ENROLL,
	NODE_RENEW,
};

struct node_challenge {
	__u8	nonce[NODE_NONCE_LEN];
	/* Opaque to the target, which sends it back as it came. */
	char	session[NODE_SESSION_MAX + 1];
};

enum node_reason {
	NODE_REASON_NONE,
	NODE_REASON_POLICY,
	NODE_REASON_VERIFY,
	NODE_REASON_EXPIRED,	/* the session: start over */
	NODE_REASON_UNKNOWN,	/* the key is not enrolled: enroll */
	NODE_REASON_BLOCKED,	/* by an operator: do not enroll */
};

/* node_id is from the service: print it through text_sanitize(). */
struct node_result {
	bool			issued;
	char			token[NODE_TOKEN_SIZE] __sensitive;
	__u64			expires_in;
	char			node_id[NODE_ID_MAX + 1];
	enum node_reason	reason;
};

/*
 * A token and when it was asked for, in seconds of CLOCK_BOOTTIME, which
 * no change of the wall clock moves. The service made it later than that,
 * so the target drops it no later than the service does.
 */
struct node_token {
	__u8	key_id[NODE_KEY_ID_LEN];
	char	url[ENROLL_URL_MAX];
	__u64	asked;
	__u64	life;
	char	token[NODE_TOKEN_SIZE] __sensitive;
};

enum node_token_age {
	NODE_TOKEN_FRESH,
	NODE_TOKEN_RENEW,	/* past half of its life, still good */
	NODE_TOKEN_EXPIRED,
};

/* 1 to NODE_TOKEN_MAX characters of the token68 alphabet of RFC 9110. */
bool node_token_valid(const char *token, size_t len);

/* A token asked for after now is of no boot this is, and expired. */
enum node_token_age node_token_age(const struct node_token *token, __u64 now);

/*
 * The request for a challenge, to enroll key into the tenant of
 * tenant_token or to renew its token, and the answer that signs one.
 * Each is terminated in buf; -E2BIG when it does not fit.
 */
int node_enroll_emit(const struct node_key *key, const char *tenant_token,
		     char *buf, size_t cap, size_t *len) __must_check;
int node_renew_emit(const __u8 key_id[NODE_KEY_ID_LEN], char *buf, size_t cap,
		    size_t *len) __must_check;
int node_answer_emit(const struct node_key *key, enum node_purpose purpose,
		     const struct node_challenge *challenge, char *buf,
		     size_t cap, size_t *len) __must_check;

/*
 * The service's two replies. -EINVAL for a document that is not the
 * message, is past its limit, or holds a member out of its form; a
 * refusal leaves no part of it in out.
 */
int node_challenge_parse(const char *doc, size_t len,
			 struct node_challenge *out) __must_check;
int node_result_parse(const char *doc, size_t len,
		      struct node_result *out) __must_check;

const char *node_reason_name(enum node_reason reason);

/*
 * NODE_TOKEN_PATH as five lines: the key's ID in hex, the service's URL,
 * when the token was asked for, how long it lives, and the token.
 */
int node_token_emit(const struct node_token *token, char *out, size_t cap,
		    size_t *len) __must_check;
/* -EINVAL for anything but the five lines, each in its form. */
int node_token_parse(const char *text, size_t len, struct node_token *out)
	__must_check;
/* 0, -ENOENT without one, or why it does not read. */
int node_token_read(struct node_token *out) __must_check;
int node_token_write(const struct node_token *token) __must_check;

#endif /* SHIRUDO_NODE_TOKEN_H */

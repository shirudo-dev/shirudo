/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A target's node token, got from the enrollment service with the node
 * key where enroll.provider is token, and renewed by the commands that
 * use it.
 */

#ifndef SHIRUDO_NODE_SESSION_H
#define SHIRUDO_NODE_SESSION_H

#include <stdbool.h>

#include "config.h"
#include "enroll_service.h"
#include "node_token.h"

/*
 * Whether the backend's services know this target by a node token. It
 * holds with invalid enroll.* settings too, under which the target has no
 * token to send: the tenant's never takes its place.
 */
bool node_token_configured(const struct config *cfg);

/*
 * Enroll key with the service into the tenant of tenant_token, and keep
 * the token and the marker it answers with. What fails is printed.
 * node_id is from the service: print it through text_sanitize().
 */
enum enroll_failure node_session_enroll(struct enroll_service *service,
					const struct node_key *key,
					const char *tenant_token,
					char node_id[NODE_ID_MAX + 1])
	__must_check;

/*
 * The token to call a service with: the kept one until half of its life
 * is over, then a new one, or the kept one until it expires when the
 * enrollment service does not answer. refused asks for a new one alone,
 * as a service just refused the kept one. Only a key the enrollment
 * service says it does not know is enrolled again. 0 or -errno, printed
 * after who, -EINVAL for invalid enroll.* settings; token is scrubbed on
 * failure.
 */
int node_session_token(const struct config *cfg, const char *who, bool refused,
		       char token[NODE_TOKEN_SIZE]) __must_check;

#endif /* SHIRUDO_NODE_SESSION_H */

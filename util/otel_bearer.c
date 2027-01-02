// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The token an OTLP export shows the collector: a node token, or the
 * token of the tenant.
 */

#include <errno.h>
#include <string.h>

#include <shirudo/string.h>

#include "image_config.h"
#include "log.h"
#include "node_session.h"
#include "otel_bearer.h"
#include "tenant.h"

static int tenant_token_load(const struct config *cfg, const char *who,
			     char token[TENANT_TOKEN_SIZE])
{
	const char *path = cfg->tenant_token_file;
	int ret;

	if (!cfg->tenant_valid) {
		pr_err("%s: the tenant settings are invalid; see shirudo config",
		       who);
		return -EINVAL;
	}
	if (!path[0])
		return 0;
	ret = tenant_token_read(path, token);
	if (ret)
		pr_err("%s: tenant.token_file %s cannot be read%s: %s", who,
		       path, image_config_active() ? " from the config image" : "",
		       ret == -EINVAL ? "it holds no tenant token" :
		       strerror(-ret));
	return ret;
}

static int node_token_renew(void *ctx)
{
	struct otel_bearer *bearer = ctx;

	return node_session_token(bearer->cfg, bearer->who, true,
				  bearer->token);
}

int otel_bearer_load(struct otel_bearer *bearer, const struct config *cfg,
		     const char *who, struct otel_opts *opts)
{
	int ret;

	*bearer = (struct otel_bearer){ .cfg = cfg, .who = who };
	if (node_token_configured(cfg)) {
		ret = node_session_token(cfg, who, false, bearer->token);
		opts->bearer_renew = node_token_renew;
		opts->bearer_ctx = bearer;
	} else {
		ret = tenant_token_load(cfg, who, bearer->token);
	}
	opts->bearer = bearer->token[0] ? bearer->token : NULL;
	return ret;
}

void otel_bearer_wipe(struct otel_bearer *bearer)
{
	memzero_explicit(bearer, sizeof(*bearer));
}

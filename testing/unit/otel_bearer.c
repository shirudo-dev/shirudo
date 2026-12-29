// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "config.h"
#include "node_session.h"
#include "otel_bearer.h"
#include "unit.h"

#define TENANT_TOKEN	"a-token-of-the-whole-tenant"

/* Settings that name a tenant token this process can read. */
static void settings(struct config *cfg, const char *provider)
{
	int fd;

	*cfg = (struct config){ .enroll_valid = true, .tenant_valid = true };
	ASSERT_TRUE(strscpy(cfg->enroll_provider, provider,
			    sizeof(cfg->enroll_provider)) > 0);
	strscpy_literal(cfg->enroll_url, "https://127.0.0.1:1");
	strscpy_literal(cfg->tenant_token_file,
			"/tmp/shirudo-unit-bearer.XXXXXX");
	fd = mkstemp(cfg->tenant_token_file);
	ASSERT_TRUE(fd >= 0);
	EXPECT_EQ(write(fd, TENANT_TOKEN, strlen(TENANT_TOKEN)),
		  (ssize_t)strlen(TENANT_TOKEN));
	close(fd);
}

static void another_provider_sends_the_tenant_token(void)
{
	struct otel_bearer bearer;
	struct otel_opts opts = {};
	struct config cfg;

	settings(&cfg, "tpm");
	EXPECT_FALSE(node_token_configured(&cfg));
	EXPECT_EQ(otel_bearer_load(&bearer, &cfg, "unit", &opts), 0);
	EXPECT_STREQ(opts.bearer, TENANT_TOKEN);
	unlink(cfg.tenant_token_file);
	otel_bearer_wipe(&bearer);
}

static void invalid_settings_never_send_it_for_a_node_token(void)
{
	struct otel_bearer bearer;
	struct otel_opts opts = {};
	struct config cfg;

	settings(&cfg, "token");
	cfg.enroll_valid = false;
	EXPECT_TRUE(node_token_configured(&cfg));
	EXPECT_EQ(otel_bearer_load(&bearer, &cfg, "unit", &opts), -EINVAL);
	EXPECT_TRUE(!opts.bearer);
	/* Without enroll.url the settings are invalid as well. */
	cfg.enroll_url[0] = '\0';
	EXPECT_TRUE(node_token_configured(&cfg));
	EXPECT_EQ(otel_bearer_load(&bearer, &cfg, "unit", &opts), -EINVAL);
	EXPECT_TRUE(!opts.bearer);
	unlink(cfg.tenant_token_file);
	otel_bearer_wipe(&bearer);
}

static const struct unit_case cases[] = {
	UNIT_CASE(another_provider_sends_the_tenant_token),
	UNIT_CASE(invalid_settings_never_send_it_for_a_node_token),
	{}
};

UNIT_SUITE(otel_bearer, cases);

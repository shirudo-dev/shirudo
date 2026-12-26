/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The token an OTLP export shows the collector.
 */

#ifndef SHIRUDO_OTEL_BEARER_H
#define SHIRUDO_OTEL_BEARER_H

#include "config.h"
#include "node_token.h"
#include "upatch_maps_otel.h"

struct otel_bearer {
	const struct config	*cfg;
	const char		*who;
	char			token[NODE_TOKEN_SIZE] __sensitive;
};

/*
 * Set the bearer of opts, which then points into *bearer: this node's
 * token where the settings give it one, renewed when a collector refuses
 * it, or else the token tenant.token_file names, or none when that is
 * empty. Prints why there is none to be had, after who.
 */
int otel_bearer_load(struct otel_bearer *bearer, const struct config *cfg,
		     const char *who, struct otel_opts *opts) __must_check;

/* For __cleanup. */
void otel_bearer_wipe(struct otel_bearer *bearer);

#endif /* SHIRUDO_OTEL_BEARER_H */

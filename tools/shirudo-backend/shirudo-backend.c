// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * shirudo-backend: the operator's client of the example backend's
 * services, which `shirudo backend` executes. Operator-only: it is not
 * linked into shirudo and a target does not ship it.
 */

#include <string.h>

#include <shirudo/misc.h>

#include "backend.h"
#include "call.h"
#include "util/harden.h"
#include "util/help.h"
#include "util/log.h"
#include "util/options.h"

static const struct help_item backend_subcmds[] = {
	{ "tree", "the trees of the tree service: where each is published" },
	{ "group", "the groups of the tree service: the tree each follows" },
	{ "node", "the nodes of the tree service: the group each is in" },
	{ "upatch", "the catalog of the upatch service: the upatches to add" },
	{ "publication", "the trees the upatch service publishes" },
	{ "health", "ask a service whether it runs" },
};

static const struct help_section backend_sections[] = {
	HELP_ITEMS("subcommands:", backend_subcmds),
};

static const struct help backend_help = {
	.usage	    = "shirudo backend <subcommand> [options]",
	.summary    = "Call the services of the example backend as an operator. "
		      "Every\nsubcommand makes one call of a service's API over "
		      "TLS 1.3 and\nprints the document the service answers "
		      "with. Operator-only:\ndispatched to the separate "
		      "shirudo-backend binary, which is resolved\nin this "
		      "order: SHIRUDO_BACKEND, the libexec directory of the "
		      "package,\nthen shirudo-backend on PATH.",
	.sections   = backend_sections,
	.n_sections = ARRAY_SIZE(backend_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend health --service https://trees.example.com:8444\n"
		      "  shirudo backend group put prod --tree fleet-base \\\n"
		      "      --service https://trees.example.com:8445 \\\n"
		      "      --token-file operator.token\n",
};

static const struct opt_spec health_opts[] = {
	CALL_ANONYMOUS_OPTS,
};

static const struct help_section health_sections[] = {
	HELP_OPTIONS("options:", health_opts),
};

static const struct help health_help = {
	.usage	    = "shirudo backend health --service <url> [--ca <path>]",
	.summary    = "Ask a service whether it runs: GET /healthz, which the "
		      "tree service,\nthe upatch service and the enrollment "
		      "service answer without a token.\nPrints ok.",
	.sections   = health_sections,
	.n_sections = ARRAY_SIZE(health_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend health --service https://trees.example.com:8444\n"
		      "  shirudo backend health --service https://127.0.0.1:8444 \\\n"
		      "      --ca /etc/shirudo/backend-ca.pem\n",
};

static int backend_health(int argc, const char **argv)
{
	struct call_request request = {
		.method = "GET", .path = "/healthz", .anonymous = true,
	};
	struct call_service service = {};
	struct opt_parser p;
	int opt;

	OPT_INIT(&p, "backend health", health_opts, &health_help, argc, argv,
		 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		if (opt == OPT_DONE)
			return 0;
		if (opt == OPT_ARG) {
			opt_usage(&p, "unexpected argument '%s'", p.value);
			return EXIT_USAGE;
		}
		if (opt < 0 || !call_option(&service, &p, opt))
			return EXIT_USAGE;
	}
	return call_run(&p, &service, &request);
}

int main(int argc, char **argv)
{
	/* Nothing writes the arguments; the parsers take them as const. */
	const char **args = (const char **)argv;
	const char *sub;

	harden_stdio();
	log_init();
	if (harden_self())
		return 1;
	if (argc < 2) {
		print_help(&backend_help);
		return EXIT_USAGE;
	}
	if (is_help(args[1])) {
		print_help(&backend_help);
		return 0;
	}
	if (is_list_cmds(args[1])) {
		print_subcmd_list(backend_subcmds, ARRAY_SIZE(backend_subcmds));
		return 0;
	}
	sub = resolve_subcommand("backend", args[1], backend_subcmds,
				 ARRAY_SIZE(backend_subcmds));
	if (!sub)
		return EXIT_USAGE;
	argc--;
	args++;
	if (!strcmp(sub, "tree"))
		return backend_tree(argc, args);
	if (!strcmp(sub, "group"))
		return backend_group(argc, args);
	if (!strcmp(sub, "node"))
		return backend_node(argc, args);
	if (!strcmp(sub, "upatch"))
		return backend_upatch(argc, args);
	if (!strcmp(sub, "publication"))
		return backend_publication(argc, args);
	return backend_health(argc, args);
}

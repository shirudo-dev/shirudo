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
	{ "build", "the builds of shirudo a tenant's nodes may run" },
	{ "machine", "the machines a tenant claims, by endorsement key" },
	{ "aws-account", "the AWS accounts a tenant registers, to enroll their instances" },
	{ "tenant", "the tenant tokens of the tree service: what a node sends" },
	{ "upatch", "the catalog of the upatch service: the upatches to add" },
	{ "publication", "the trees the upatch service publishes" },
	{ "sbom", "the images of the SBOM service: their SBOMs and findings" },
	{ "issuer", "be your own issuer: make its key and print its key set" },
	{ "login", "sign tokens with your issuer's key and keep them in the session" },
	{ "status", "print the session: its services and when their tokens expire" },
	{ "logout", "remove the session file" },
	{ "session", "ask a service who a token speaks for, and until when" },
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
		      "with. After `shirudo backend\nlogin` a subcommand takes "
		      "its service and its token from the session.\n"
		      "Operator-only: "
		      "dispatched to the separate "
		      "shirudo-backend binary, which\nis resolved in this "
		      "order: SHIRUDO_BACKEND, the libexec directory of\nthe "
		      "package, then shirudo-backend on PATH.",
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

static const struct opt_spec session_opts[] = {
	CALL_OPTS,
};

static const struct help_section session_sections[] = {
	HELP_OPTIONS("options:", session_opts),
};

static const struct help session_help = {
	.usage	    = "shirudo backend session --service <url> "
		      "--token-file <path>\n"
		      "           [--ca <path>]",
	.summary    = "Ask the tree service or the upatch service who a token "
		      "speaks for:\nGET /v1/session, which answers with the "
		      "token's tenant and operator,\nthe service's audience "
		      "and when the token expires, in seconds since\nthe "
		      "epoch. A token the service does not take is status "
		      "401.",
	.sections   = session_sections,
	.n_sections = ARRAY_SIZE(session_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend session --service https://trees.example.com:8445 \\\n"
		      "      --token-file operator.token\n",
};

/* A call that takes the options of every call and no argument. */
static int call_plain(const char *command, const struct opt_spec *opts,
		      size_t n_opts, const struct help *help, int argc,
		      const char **argv, const struct call_request *request)
{
	struct call_service service = {};
	struct opt_parser p;
	int opt;

	opt_init(&p, command, opts, n_opts, help, argc, argv, 1);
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
	return call_run(&p, &service, request);
}

static int backend_health(int argc, const char **argv)
{
	struct call_request request = {
		.method = "GET", .path = "/healthz", .anonymous = true,
	};

	return call_plain("backend health", health_opts,
			  ARRAY_SIZE(health_opts), &health_help, argc, argv,
			  &request);
}

static int backend_session(int argc, const char **argv)
{
	struct call_request request = {
		.method = "GET", .path = "/v1/session",
	};

	return call_plain("backend session", session_opts,
			  ARRAY_SIZE(session_opts), &session_help, argc, argv,
			  &request);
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
	if (!strcmp(sub, "build"))
		return backend_build(argc, args);
	if (!strcmp(sub, "machine"))
		return backend_machine(argc, args);
	if (!strcmp(sub, "aws-account"))
		return backend_aws_account(argc, args);
	if (!strcmp(sub, "tenant"))
		return backend_tenant(argc, args);
	if (!strcmp(sub, "upatch"))
		return backend_upatch(argc, args);
	if (!strcmp(sub, "publication"))
		return backend_publication(argc, args);
	if (!strcmp(sub, "sbom"))
		return backend_sbom(argc, args);
	if (!strcmp(sub, "issuer"))
		return backend_issuer(argc, args);
	if (!strcmp(sub, "login"))
		return backend_login(argc, args);
	if (!strcmp(sub, "status"))
		return backend_status(argc, args);
	if (!strcmp(sub, "logout"))
		return backend_logout(argc, args);
	if (!strcmp(sub, "session"))
		return backend_session(argc, args);
	return backend_health(argc, args);
}

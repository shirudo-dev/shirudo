// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * `shirudo backend issuer`: the key of an operator who is their own
 * issuer, and its public half in the form the services read.
 */

#include <stdio.h>
#include <string.h>

#include <shirudo/misc.h>

#include "backend.h"
#include "issuer.h"
#include "util/help.h"
#include "util/json.h"
#include "util/log.h"
#include "util/options.h"

enum issuer_opt {
	ISSUER_KEY,
};

static const struct opt_spec issuer_opts[] = {
	[ISSUER_KEY] = { "--key", 0, 0, "<issuer.pem>",
		"the file of the issuer's private key" },
};

static const struct help_section issuer_opt_sections[] = {
	HELP_OPTIONS("options:", issuer_opts),
};

static const struct help_item issuer_subcmds[] = {
	{ "init", "make the issuer's key" },
	{ "jwks", "print the public key for the key file of a service" },
};

static const struct help_section issuer_sections[] = {
	HELP_ITEMS("subcommands:", issuer_subcmds),
};

static const struct help issuer_help = {
	.usage	    = "shirudo backend issuer <subcommand> --key <issuer.pem>",
	.summary    = "Be the issuer of your own tokens, where one operator "
		      "runs the backend\nand no identity provider signs "
		      "tokens for it. Whoever reads the key\ncan make a token "
		      "for any tenant: keep it on the host of that one\n"
		      "operator.",
	.sections   = issuer_sections,
	.n_sections = ARRAY_SIZE(issuer_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend issuer init --key issuer.pem\n"
		      "  shirudo backend issuer jwks --key issuer.pem\n",
};

static const struct help issuer_init_help = {
	.usage	    = "shirudo backend issuer init --key <issuer.pem>",
	.summary    = "Make an Ed25519 key and write it to a new file that "
		      "only you can\nread. A file of that name is left as it "
		      "is.",
	.sections   = issuer_opt_sections,
	.n_sections = ARRAY_SIZE(issuer_opt_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend issuer init --key issuer.pem\n",
};

static const struct help issuer_jwks_help = {
	.usage	    = "shirudo backend issuer jwks --key <issuer.pem>",
	.summary    = "Print the JWK set of the key's public half: the file "
		      "the policy of\nthe tree service and of the upatch "
		      "service names in tokens.keys_file.\nA service reads it "
		      "once, when it starts.",
	.sections   = issuer_opt_sections,
	.n_sections = ARRAY_SIZE(issuer_opt_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend issuer jwks --key issuer.pem\n",
};

/* The --key of an issuer command, or NULL once its usage error is said. */
static const char *issuer_key_option(struct opt_parser *p, int *status)
{
	const char *path = NULL;
	int opt;

	*status = EXIT_USAGE;
	for (opt = opt_next(p); opt != OPT_END; opt = opt_next(p)) {
		if (opt == OPT_DONE) {
			*status = 0;
			return NULL;
		}
		if (opt == OPT_ARG)
			opt_usage(p, "unexpected argument '%s'", p->value);
		if (opt < 0)
			return NULL;
		path = p->value;
	}
	if (!path)
		opt_usage(p, "takes --key <issuer.pem>");
	return path;
}

static int issuer_init(int argc, const char **argv)
{
	struct opt_parser p;
	const char *path;
	int status;

	OPT_INIT(&p, "backend issuer init", issuer_opts, &issuer_init_help,
		 argc, argv, 0);
	path = issuer_key_option(&p, &status);
	if (!path)
		return status;
	return issuer_key_create(p.command, path) ? 1 : 0;
}

static int issuer_print_jwks(int argc, const char **argv)
{
	char document[256];
	struct json_emit e = { .buf = document, .cap = sizeof(document) };
	struct issuer_key *key;
	struct opt_parser p;
	const char *path;
	int status;

	OPT_INIT(&p, "backend issuer jwks", issuer_opts, &issuer_jwks_help,
		 argc, argv, 0);
	path = issuer_key_option(&p, &status);
	if (!path)
		return status;
	if (issuer_key_open(p.command, path, &key))
		return 1;
	issuer_jwks(key, &e);
	issuer_key_free(key);
	if (e.err || puts(document) == EOF || fflush(stdout)) {
		pr_err("%s: cannot write the key set", p.command);
		return 1;
	}
	return 0;
}

int backend_issuer(int argc, const char **argv)
{
	const char *sub;

	if (argc < 2) {
		print_help(&issuer_help);
		return EXIT_USAGE;
	}
	if (is_help(argv[1])) {
		print_help(&issuer_help);
		return 0;
	}
	if (is_list_cmds(argv[1])) {
		print_subcmd_list(issuer_subcmds, ARRAY_SIZE(issuer_subcmds));
		return 0;
	}
	sub = resolve_subcommand("backend issuer", argv[1], issuer_subcmds,
				 ARRAY_SIZE(issuer_subcmds));
	if (!sub)
		return EXIT_USAGE;
	argc -= 2;
	argv += 2;
	if (!strcmp(sub, "init"))
		return issuer_init(argc, argv);
	return issuer_print_jwks(argc, argv);
}

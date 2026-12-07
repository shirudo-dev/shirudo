// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * `shirudo backend issuer`: the key of an operator who is their own
 * issuer, and its public half in the form the services read.
 * `shirudo backend login`: tokens of that key, checked with the
 * services and kept in the session, which `status` shows and `logout`
 * removes.
 */

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "backend.h"
#include "call.h"
#include "issuer.h"
#include "session.h"
#include "util/format.h"
#include "util/help.h"
#include "util/http.h"
#include "util/json.h"
#include "util/log.h"
#include "util/options.h"
#include "util/timefmt.h"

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

enum login_opt {
	LOGIN_KEY,
	LOGIN_ISSUER,
	LOGIN_TENANT,
	LOGIN_OPERATOR,
	LOGIN_TREE,
	LOGIN_UPATCH,
	LOGIN_TREE_AUDIENCE,
	LOGIN_UPATCH_AUDIENCE,
	LOGIN_TTL,
	LOGIN_CA,
	LOGIN_OPTS,
};

#define LOGIN_TTL_DEFAULT	3600u
/* The longest a policy's tokens.max_lifetime_s lets a token live. */
#define LOGIN_TTL_MAX		86400u

static const struct opt_spec login_opts[] = {
	[LOGIN_KEY] = { "--key", 0, 0, "<issuer.pem>",
		"the file of the issuer's private key" },
	[LOGIN_ISSUER] = { "--issuer", 0, 0, "<name>",
		"the tokens.issuer of the services' policies" },
	[LOGIN_TENANT] = { "--tenant", 0, 0, "<tenant>",
		"the tenant whose records the session reads and changes" },
	[LOGIN_OPERATOR] = { "--operator", 0, 0, "<name>",
		"the name the services record with every change" },
	[LOGIN_TREE] = { "--tree", 0, 0, "<url>",
		"the operator API of the tree service" },
	[LOGIN_UPATCH] = { "--upatch", 0, 0, "<url>",
		"the upatch service" },
	[LOGIN_TREE_AUDIENCE] = { "--tree-audience", 0, 0, "<name>",
		"the tokens.audience of the tree service, shirudo-tree unless given" },
	[LOGIN_UPATCH_AUDIENCE] = { "--upatch-audience", 0, 0, "<name>",
		"the tokens.audience of the upatch service, shirudo-upatch unless given" },
	[LOGIN_TTL] = { "--ttl", 0, 0, "<seconds>",
		"how long the tokens last, 1 to 86400, 3600 unless given" },
	[LOGIN_CA] = { "--ca", 0, 0, "<path>",
		"a PEM certificate to trust besides the system's" },
};

static const struct help_section login_sections[] = {
	HELP_OPTIONS("options:", login_opts),
};

static const struct help login_help = {
	.usage	    = "shirudo backend login --key <issuer.pem> --issuer <name> "
		      "--tenant <tenant>\n"
		      "           --operator <name> [--tree <url>] "
		      "[--upatch <url>]\n"
		      "           [--tree-audience <name>] "
		      "[--upatch-audience <name>]\n"
		      "           [--ttl <seconds>] [--ca <path>]\n"
		      "       shirudo backend login",
	.summary    = "Log in to the tree service, the upatch service or both "
		      "as your own\nissuer: sign a token for each with the "
		      "key of `shirudo backend issuer\ninit`, ask the service "
		      "whether it takes the token, and keep the tokens\nin "
		      "the session file, which only you can read. Nothing is "
		      "kept unless\nevery service named takes its token. "
		      "Without options, log in again\nas the session says, "
		      "for the tokens that follow the ones that expired.",
	.sections   = login_sections,
	.n_sections = ARRAY_SIZE(login_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend login --key issuer.pem --issuer backend.example.com \\\n"
		      "      --tenant acme --operator alice \\\n"
		      "      --tree https://trees.example.com:8445 \\\n"
		      "      --upatch https://upatches.example.com:8446\n"
		      "  shirudo backend login\n",
};

/* The path of an option's file as any directory names it. */
static bool login_path(const struct opt_parser *p, const char *option,
		       const char *given, char resolved[PATH_MAX])
{
	if (realpath(given, resolved))
		return true;
	pr_err("%s: cannot find the file %s of %s: %s", p->command, given,
	       option, strerror(errno));
	return false;
}

static bool login_text(const struct opt_parser *p, const char *option,
		       const char *given, char *text, size_t size)
{
	if (strscpy(text, given, size) >= 0)
		return true;
	opt_usage(p, "%s takes at most %zu bytes", option, size - 1);
	return false;
}

/*
 * The session the options ask for. The command's exit status when they
 * do not say one: EXIT_USAGE once the usage error is said, or 1.
 */
static int login_session(const struct opt_parser *p,
			 const char *value[LOGIN_OPTS], __u64 ttl,
			 struct session *session)
{
	static const int url_of[SESSION_SERVICES] = {
		[SESSION_TREE] = LOGIN_TREE, [SESSION_UPATCH] = LOGIN_UPATCH,
	};
	static const int audience_of[SESSION_SERVICES] = {
		[SESSION_TREE] = LOGIN_TREE_AUDIENCE,
		[SESSION_UPATCH] = LOGIN_UPATCH_AUDIENCE,
	};
	static const char *const audience_default[SESSION_SERVICES] = {
		[SESSION_TREE] = "shirudo-tree",
		[SESSION_UPATCH] = "shirudo-upatch",
	};
	size_t i;

	if (!value[LOGIN_ISSUER] || !value[LOGIN_TENANT] ||
	    !value[LOGIN_OPERATOR]) {
		opt_usage(p, "takes --issuer <name>, --tenant <tenant> and --operator <name> with --key");
		return EXIT_USAGE;
	}
	if (!value[LOGIN_TREE] && !value[LOGIN_UPATCH]) {
		opt_usage(p, "takes --tree <url>, --upatch <url> or both");
		return EXIT_USAGE;
	}
	if (!login_text(p, "--issuer", value[LOGIN_ISSUER], session->issuer,
			sizeof(session->issuer)) ||
	    !login_text(p, "--tenant", value[LOGIN_TENANT], session->tenant,
			sizeof(session->tenant)) ||
	    !login_text(p, "--operator", value[LOGIN_OPERATOR],
			session->operator, sizeof(session->operator)))
		return EXIT_USAGE;
	session->ttl = ttl;
	for (i = 0; i < SESSION_SERVICES; i++) {
		struct session_entry *entry = &session->service[i];
		const char *audience = value[audience_of[i]];

		if (!value[url_of[i]])
			continue;
		if (!login_text(p, login_opts[url_of[i]].name,
				value[url_of[i]], entry->url,
				sizeof(entry->url)) ||
		    !login_text(p, login_opts[audience_of[i]].name,
				audience ? audience : audience_default[i],
				entry->audience, sizeof(entry->audience)))
			return EXIT_USAGE;
		if (value[LOGIN_CA] &&
		    !login_path(p, "--ca", value[LOGIN_CA], entry->ca))
			return 1;
	}
	return login_path(p, "--key", value[LOGIN_KEY], session->key) ? 0 : 1;
}

/* Whether the service's answer is the session of the token with claims. */
static bool session_answered(const struct http_reply *reply,
			     const struct issuer_claims *claims)
{
	char tenant[SESSION_TEXT_SIZE], operator[SESSION_TEXT_SIZE];
	char audience[SESSION_TEXT_SIZE];
	__s64 expires = -1;
	struct json_field fields[] = {
		{ .key = "tenant", .type = JSON_T_STRING, .dst = tenant,
		  .dst_cap = sizeof(tenant) },
		{ .key = "operator", .type = JSON_T_STRING, .dst = operator,
		  .dst_cap = sizeof(operator) },
		{ .key = "audience", .type = JSON_T_STRING, .dst = audience,
		  .dst_cap = sizeof(audience) },
		{ .key = "expires", .type = JSON_T_INT, .dst = &expires },
	};
	size_t i;

	if (json_parse(reply->body, reply->len, fields, ARRAY_SIZE(fields)))
		return false;
	for (i = 0; i < ARRAY_SIZE(fields); i++) {
		if (!fields[i].seen)
			return false;
	}
	return !strcmp(tenant, claims->tenant) &&
	       !strcmp(operator, claims->operator) &&
	       !strcmp(audience, claims->audience) &&
	       expires >= 0 && (__u64)expires == claims->expires;
}

/* A token of key for one service of the session, once the service takes it. */
static int login_service(const char *command, const struct issuer_key *key,
			 const struct session *session,
			 struct session_entry *entry, __u64 now)
{
	struct call_request request = {
		.method = "GET", .path = "/v1/session",
	};
	struct call_service service = {
		.url = entry->url, .ca_file = entry->ca[0] ? entry->ca : NULL,
	};
	struct issuer_claims claims = {
		.issuer = session->issuer, .audience = entry->audience,
		.tenant = session->tenant, .operator = session->operator,
		.issued = now, .expires = now + session->ttl,
	};
	struct http_reply reply = {};
	int ret;

	ret = issuer_token(key, &claims, entry->token);
	if (ret) {
		pr_err("%s: cannot sign a token for the service at %s: %s",
		       command, entry->url, strerror(-ret));
		return ret;
	}
	ret = call_exchange(command, &service, entry->token, &request, &reply);
	if (ret)
		goto out;
	ret = -EACCES;
	if (reply.status == 401)
		pr_err("%s: the service at %s does not take a token of this key for the issuer %s and the audience %s: its policy names another, its key file lacks the key of `shirudo backend issuer jwks`, or its clock is not this host's",
		       command, entry->url, claims.issuer, claims.audience);
	else if (reply.status != 200)
		call_refused(command, &reply);
	else if (!session_answered(&reply, &claims))
		pr_err("%s: the service at %s did not answer with the session of the token it was sent",
		       command, entry->url);
	else
		ret = 0;
	entry->expires = claims.expires;
out:
	http_reply_free(&reply);
	return ret;
}

static int session_report(const char *command, const struct session *session)
{
	char path[PATH_MAX], expires[32];
	size_t i, n = 0;

	if (session_path(command, path))
		return 1;
	for (i = 0; i < SESSION_SERVICES; i++)
		n += session->service[i].url[0] ? 1 : 0;
	printf("%-22s %s\n", "Session file:", path);
	printf("%-22s %s\n", "Issuer:", session->issuer);
	printf("%-22s %s\n", "Tenant:", session->tenant);
	printf("%-22s %s\n", "Operator:", session->operator);
	printf("\nServices (%zu):\n", n);
	printf("  %-*s  %-20s  %s\n", NAME_COLUMN_MIN, "NAME", "EXPIRES",
	       "URL");
	for (i = 0; i < SESSION_SERVICES; i++) {
		const struct session_entry *entry = &session->service[i];

		if (!entry->url[0])
			continue;
		if (iso8601((time_t)entry->expires, expires, sizeof(expires)))
			strscpy_literal(expires, "?");
		printf("  %-*s  %-20s  %s\n", NAME_COLUMN_MIN,
		       session_service_name((enum session_service)i), expires,
		       entry->url);
	}
	return fflush(stdout) ? 1 : 0;
}

/* Sign in to every service of the session and keep it. */
static int login_run(const char *command, struct session *session)
{
	__u64 now = (__u64)time(NULL);
	struct issuer_key *key;
	int ret;
	size_t i;

	ret = issuer_key_open(command, session->key, &key);
	if (ret)
		return 1;
	for (i = 0; i < SESSION_SERVICES && !ret; i++) {
		if (session->service[i].url[0])
			ret = login_service(command, key, session,
					    &session->service[i], now);
	}
	issuer_key_free(key);
	if (ret || session_write(command, session))
		return 1;
	return session_report(command, session);
}

int backend_login(int argc, const char **argv)
{
	const char *value[LOGIN_OPTS] = {};
	__u64 ttl = LOGIN_TTL_DEFAULT;
	struct session *session;
	struct opt_parser p;
	int opt, status, ret;
	bool given = false;

	OPT_INIT(&p, "backend login", login_opts, &login_help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		if (opt == OPT_DONE)
			return 0;
		if (opt == OPT_ARG)
			opt_usage(&p, "unexpected argument '%s'", p.value);
		if (opt < 0)
			return EXIT_USAGE;
		if (opt == LOGIN_TTL && opt_u64(&p, 1, LOGIN_TTL_MAX, &ttl))
			return EXIT_USAGE;
		value[opt] = p.value;
		given = true;
	}
	if (given && !value[LOGIN_KEY]) {
		opt_usage(&p, "takes --key <issuer.pem> with its other options, or none of them to log in again");
		return EXIT_USAGE;
	}
	session = session_new();
	if (!session)
		return 1;
	if (given) {
		status = login_session(&p, value, ttl, session);
	} else {
		ret = session_read(p.command, session);
		if (ret == -ENOENT)
			pr_err("%s: no session to log in again from: give --key <issuer.pem> and the options that go with it",
			       p.command);
		status = ret ? 1 : 0;
	}
	if (!status)
		status = login_run(p.command, session);
	session_free(session);
	return status;
}

static const struct help status_help = {
	.usage	    = "shirudo backend status",
	.summary    = "Print the session of `shirudo backend login`: its file, "
		      "who its tokens\nspeak for, and each service with the "
		      "time its token expires, in UTC.\nNever a token. Asks "
		      "no service: `shirudo backend session` does.",
	.footer	    = "Examples:\n"
		      "  shirudo backend status\n",
};

static const struct help logout_help = {
	.usage	    = "shirudo backend logout",
	.summary    = "Remove the session file of `shirudo backend login`. The "
		      "services keep\nno session, so a token that was in the "
		      "file is good until it expires\nfor whoever holds a "
		      "copy.",
	.footer	    = "Examples:\n"
		      "  shirudo backend logout\n",
};

/* A command that takes nothing; whether to go on, or *status to return. */
static bool no_arguments(struct opt_parser *p, int *status)
{
	int opt;

	*status = EXIT_USAGE;
	for (opt = opt_next(p); opt != OPT_END; opt = opt_next(p)) {
		if (opt == OPT_DONE)
			*status = 0;
		else if (opt == OPT_ARG)
			opt_usage(p, "unexpected argument '%s'", p->value);
		return false;
	}
	return true;
}

int backend_status(int argc, const char **argv)
{
	struct session *session;
	struct opt_parser p;
	int status, ret;

	opt_init(&p, "backend status", NULL, 0, &status_help, argc, argv, 1);
	if (!no_arguments(&p, &status))
		return status;
	session = session_new();
	if (!session)
		return 1;
	ret = session_read(p.command, session);
	if (ret == -ENOENT)
		pr_err("%s: no session: run `shirudo backend login`",
		       p.command);
	status = ret ? 1 : session_report(p.command, session);
	session_free(session);
	return status;
}

int backend_logout(int argc, const char **argv)
{
	struct opt_parser p;
	int status;

	opt_init(&p, "backend logout", NULL, 0, &logout_help, argc, argv, 1);
	if (!no_arguments(&p, &status))
		return status;
	return session_remove(p.command) ? 1 : 0;
}

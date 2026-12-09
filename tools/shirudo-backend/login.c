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
#include "oidc.h"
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
	LOGIN_CLIENT_ID,
	LOGIN_ISSUER,
	LOGIN_TENANT,
	LOGIN_OPERATOR,
	LOGIN_TREE,
	LOGIN_UPATCH,
	LOGIN_SBOM,
	LOGIN_TREE_AUDIENCE,
	LOGIN_UPATCH_AUDIENCE,
	LOGIN_SBOM_AUDIENCE,
	LOGIN_TTL,
	LOGIN_SCOPE,
	LOGIN_CA,
	LOGIN_ISSUER_CA,
	LOGIN_OPTS,
};

#define LOGIN_TTL_DEFAULT	3600u
/* The longest a policy's tokens.max_lifetime_s lets a token live. */
#define LOGIN_TTL_MAX		86400u
/* A command signs in again this long before its token expires. */
#define LOGIN_REFRESH_AHEAD	60u

static const struct opt_spec login_opts[] = {
	[LOGIN_KEY] = { "--key", 0, 0, "<issuer.pem>",
		"sign the tokens yourself, with this private key of your issuer" },
	[LOGIN_CLIENT_ID] = { "--client-id", 0, 0, "<id>",
		"ask the identity provider of --issuer for the token, as this client" },
	[LOGIN_ISSUER] = { "--issuer", 0, 0, "<name>",
		"the tokens.issuer of the services' policies, or the provider's https URL" },
	[LOGIN_TENANT] = { "--tenant", 0, 0, "<tenant>",
		"the tenant the session acts in; with --client-id, for an account with several" },
	[LOGIN_OPERATOR] = { "--operator", 0, 0, "<name>",
		"with --key: the name the services record with every change" },
	[LOGIN_TREE] = { "--tree", 0, 0, "<url>",
		"the operator API of the tree service" },
	[LOGIN_UPATCH] = { "--upatch", 0, 0, "<url>",
		"the upatch service" },
	[LOGIN_SBOM] = { "--sbom", 0, 0, "<url>",
		"the SBOM service" },
	[LOGIN_TREE_AUDIENCE] = { "--tree-audience", 0, 0, "<name>",
		"with --key: the tree service's tokens.audience, shirudo-tree unless given" },
	[LOGIN_UPATCH_AUDIENCE] = { "--upatch-audience", 0, 0, "<name>",
		"with --key: the upatch service's tokens.audience, shirudo-upatch unless given" },
	[LOGIN_SBOM_AUDIENCE] = { "--sbom-audience", 0, 0, "<name>",
		"with --key: the SBOM service's tokens.audience, shirudo-sbom unless given" },
	[LOGIN_TTL] = { "--ttl", 0, 0, "<seconds>",
		"with --key: how long the tokens last, 1 to 86400, 3600 unless given" },
	[LOGIN_SCOPE] = { "--scope", 0, 0, "<scopes>",
		"with --client-id: the scopes to ask the provider for, separated by spaces" },
	[LOGIN_CA] = { "--ca", 0, 0, "<path>",
		"a PEM certificate to trust for the services besides the system's" },
	[LOGIN_ISSUER_CA] = { "--issuer-ca", 0, 0, "<path>",
		"with --client-id: a PEM certificate to trust for the provider too" },
};

static const struct help_section login_sections[] = {
	HELP_OPTIONS("options:", login_opts),
};

static const struct help login_help = {
	.usage	    = "shirudo backend login --client-id <id> --issuer <url> "
		      "[--scope <scopes>]\n"
		      "           [--tenant <tenant>] [--tree <url>] "
		      "[--upatch <url>]\n"
		      "           [--sbom <url>] [--ca <path>] "
		      "[--issuer-ca <path>]\n"
		      "       shirudo backend login --key <issuer.pem> "
		      "--issuer <name> --tenant <tenant>\n"
		      "           --operator <name> [--tree <url>] "
		      "[--upatch <url>]\n"
		      "           [--sbom <url>] [--tree-audience <name>]\n"
		      "           [--upatch-audience <name>] "
		      "[--sbom-audience <name>]\n"
		      "           [--ttl <seconds>] [--ca <path>]\n"
		      "       shirudo backend login",
	.summary    = "Log in to the tree service, the upatch service, the SBOM "
		      "service or\nseveral of them, and keep the tokens in the "
		      "session file, which only\nyou can read. Nothing is kept "
		      "unless every service named takes its\ntoken.\n\n"
		      "With --client-id, an OpenID Connect provider issues the "
		      "token: login\nprints an address and a code, you approve "
		      "in a browser on any device,\nand the provider's token "
		      "says who you are. Where the tree service makes\n"
		      "tenants, your account gets one at its first login; "
		      "an account with\nseveral tenants names the one to act "
		      "in with --tenant, and logs in\nagain to act in "
		      "another. With --key, you are your\nown issuer "
		      "and login signs the tokens, as on a host where one "
		      "person\nruns the backend. Without options, log in again "
		      "as the session says.",
	.sections   = login_sections,
	.n_sections = ARRAY_SIZE(login_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend login --client-id shirudo-cli \\\n"
		      "      --issuer https://id.example.com/realms/ops \\\n"
		      "      --tree https://trees.example.com:8445 \\\n"
		      "      --upatch https://upatches.example.com:8446\n"
		      "  shirudo backend login --client-id shirudo-cli \\\n"
		      "      --issuer https://id.example.com/dex \\\n"
		      "      --scope 'openid email federated:id offline_access' \\\n"
		      "      --tenant acme --tree https://trees.example.com:8445\n"
		      "  shirudo backend login --key issuer.pem --issuer backend.example.com \\\n"
		      "      --tenant acme --operator alice \\\n"
		      "      --tree https://trees.example.com:8445\n"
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

static bool login_text(const struct opt_parser *p, int opt, const char *given,
		       char *text, size_t size)
{
	if (strscpy(text, given, size) >= 0)
		return true;
	opt_usage(p, "%s takes at most %zu bytes", login_opts[opt].name,
		  size - 1);
	return false;
}

/* Whether none of the options a way of logging in has no use for is given. */
static bool login_none_of(const struct opt_parser *p,
			  const char *value[LOGIN_OPTS], const int *others,
			  size_t n, int way)
{
	size_t i;

	for (i = 0; i < n; i++) {
		if (!value[others[i]])
			continue;
		opt_usage(p, "%s does not go with %s",
			  login_opts[others[i]].name, login_opts[way].name);
		return false;
	}
	return true;
}

/* What login asks every service for, however it gets the token. */
static int login_services(const struct opt_parser *p,
			  const char *value[LOGIN_OPTS],
			  struct session *session)
{
	static const int url_of[SESSION_SERVICES] = {
		[SESSION_TREE] = LOGIN_TREE, [SESSION_UPATCH] = LOGIN_UPATCH,
		[SESSION_SBOM] = LOGIN_SBOM,
	};
	bool named = false;
	size_t i;

	if (!value[LOGIN_ISSUER]) {
		opt_usage(p, "takes --issuer <name>");
		return EXIT_USAGE;
	}
	for (i = 0; i < SESSION_SERVICES; i++)
		named = named || value[url_of[i]];
	if (!named) {
		opt_usage(p, "takes --tree <url>, --upatch <url>, --sbom <url> or several of them");
		return EXIT_USAGE;
	}
	if (!login_text(p, LOGIN_ISSUER, value[LOGIN_ISSUER], session->issuer,
			sizeof(session->issuer)))
		return EXIT_USAGE;
	for (i = 0; i < SESSION_SERVICES; i++) {
		struct session_entry *entry = &session->service[i];

		if (!value[url_of[i]])
			continue;
		if (!login_text(p, url_of[i], value[url_of[i]], entry->url,
				sizeof(entry->url)))
			return EXIT_USAGE;
		if (value[LOGIN_CA] &&
		    !login_path(p, "--ca", value[LOGIN_CA], entry->ca))
			return 1;
	}
	return 0;
}

/*
 * The session of an operator who signs their own tokens. The command's
 * exit status when the options do not say one: EXIT_USAGE once the
 * usage error is said, or 1.
 */
static int login_with_key(const struct opt_parser *p,
			  const char *value[LOGIN_OPTS], __u64 ttl,
			  struct session *session)
{
	static const int others[] = {
		LOGIN_CLIENT_ID, LOGIN_SCOPE, LOGIN_ISSUER_CA,
	};
	static const int audience_of[SESSION_SERVICES] = {
		[SESSION_TREE] = LOGIN_TREE_AUDIENCE,
		[SESSION_UPATCH] = LOGIN_UPATCH_AUDIENCE,
		[SESSION_SBOM] = LOGIN_SBOM_AUDIENCE,
	};
	static const char *const audience_default[SESSION_SERVICES] = {
		[SESSION_TREE] = "shirudo-tree",
		[SESSION_UPATCH] = "shirudo-upatch",
		[SESSION_SBOM] = "shirudo-sbom",
	};
	size_t i;
	int ret;

	if (!login_none_of(p, value, others, ARRAY_SIZE(others), LOGIN_KEY))
		return EXIT_USAGE;
	if (!value[LOGIN_ISSUER] || !value[LOGIN_TENANT] ||
	    !value[LOGIN_OPERATOR]) {
		opt_usage(p, "takes --issuer <name>, --tenant <tenant> and --operator <name> with --key");
		return EXIT_USAGE;
	}
	ret = login_services(p, value, session);
	if (ret)
		return ret;
	if (!login_text(p, LOGIN_TENANT, value[LOGIN_TENANT], session->tenant,
			sizeof(session->tenant)) ||
	    !login_text(p, LOGIN_OPERATOR, value[LOGIN_OPERATOR],
			session->operator, sizeof(session->operator)))
		return EXIT_USAGE;
	session->method = SESSION_KEY;
	session->ttl = ttl;
	for (i = 0; i < SESSION_SERVICES; i++) {
		struct session_entry *entry = &session->service[i];
		const char *audience = value[audience_of[i]];

		if (entry->url[0] &&
		    !login_text(p, audience_of[i],
				audience ? audience : audience_default[i],
				entry->audience, sizeof(entry->audience)))
			return EXIT_USAGE;
	}
	return login_path(p, "--key", value[LOGIN_KEY], session->key) ? 0 : 1;
}

/* The session of an operator an identity provider vouches for. */
static int login_with_provider(const struct opt_parser *p,
			       const char *value[LOGIN_OPTS],
			       struct session *session)
{
	static const int others[] = {
		LOGIN_OPERATOR, LOGIN_TREE_AUDIENCE,
		LOGIN_UPATCH_AUDIENCE, LOGIN_SBOM_AUDIENCE, LOGIN_TTL,
	};
	int ret;

	if (!login_none_of(p, value, others, ARRAY_SIZE(others),
			   LOGIN_CLIENT_ID))
		return EXIT_USAGE;
	ret = login_services(p, value, session);
	if (ret)
		return ret;
	if (!login_text(p, LOGIN_CLIENT_ID, value[LOGIN_CLIENT_ID],
			session->client_id, sizeof(session->client_id)) ||
	    (value[LOGIN_SCOPE] &&
	     !login_text(p, LOGIN_SCOPE, value[LOGIN_SCOPE], session->scope,
			 sizeof(session->scope))) ||
	    (value[LOGIN_TENANT] &&
	     !login_text(p, LOGIN_TENANT, value[LOGIN_TENANT], session->tenant,
			 sizeof(session->tenant))))
		return EXIT_USAGE;
	session->method = SESSION_DEVICE;
	if (value[LOGIN_ISSUER_CA] &&
	    !login_path(p, "--issuer-ca", value[LOGIN_ISSUER_CA],
			session->issuer_ca))
		return 1;
	return 0;
}

/* What a service says of the token of a call. */
struct session_answer {
	char	tenant[SESSION_TEXT_SIZE];
	char	operator[SESSION_TEXT_SIZE];
	char	audience[SESSION_TEXT_SIZE];
	__u64	expires;
};

static int answer_parse(const struct http_reply *reply,
			struct session_answer *answer)
{
	__s64 expires = -1;
	struct json_field fields[] = {
		{ .key = "tenant", .type = JSON_T_STRING,
		  .dst = answer->tenant, .dst_cap = sizeof(answer->tenant) },
		{ .key = "operator", .type = JSON_T_STRING,
		  .dst = answer->operator,
		  .dst_cap = sizeof(answer->operator) },
		{ .key = "audience", .type = JSON_T_STRING,
		  .dst = answer->audience,
		  .dst_cap = sizeof(answer->audience) },
		{ .key = "expires", .type = JSON_T_INT, .dst = &expires },
	};
	size_t i;

	*answer = (struct session_answer){};
	if (json_parse(reply->body, reply->len, fields, ARRAY_SIZE(fields)))
		return -EINVAL;
	for (i = 0; i < ARRAY_SIZE(fields); i++) {
		if (!fields[i].seen)
			return -EINVAL;
	}
	if (expires < 0)
		return -EINVAL;
	answer->expires = (__u64)expires;
	return 0;
}

/*
 * Ask the service of entry for the session of the token entry holds,
 * in tenant where one is named. 0 with its answer, or a negative errno
 * once reported: refused is what to say of a status 401, which the
 * service explains to nobody.
 */
static int service_session(const char *command,
			   const struct session_entry *entry,
			   const char *tenant, const char *refused,
			   struct session_answer *answer)
{
	struct call_request request = {
		.method = "GET", .path = "/v1/session",
	};
	struct call_service service = {
		.url = entry->url, .ca_file = entry->ca[0] ? entry->ca : NULL,
		.tenant = tenant[0] ? tenant : NULL,
	};
	struct http_reply reply = {};
	int ret;

	ret = call_exchange(command, &service, entry->token, &request, &reply);
	if (ret)
		goto out;
	ret = -EACCES;
	if (reply.status == 401)
		pr_err("%s: the service at %s does not take the token: %s",
		       command, entry->url, refused);
	else if (reply.status == 403 && !tenant[0])
		pr_err("%s: the service at %s takes the token and gives the account no tenant to act in: give --tenant <tenant> where the account has several",
		       command, entry->url);
	else if (reply.status != 200)
		call_refused(command, &reply);
	else if (answer_parse(&reply, answer))
		pr_err("%s: the service at %s did not answer with a session",
		       command, entry->url);
	else
		ret = 0;
out:
	http_reply_free(&reply);
	return ret;
}

/* A token of key for one service of the session, once the service takes it. */
static int sign_for_service(const char *command, const struct issuer_key *key,
			    const struct session *session,
			    struct session_entry *entry, __u64 now)
{
	struct issuer_claims claims = {
		.issuer = session->issuer, .audience = entry->audience,
		.tenant = session->tenant, .operator = session->operator,
		.issued = now, .expires = now + session->ttl,
	};
	struct session_answer answer;
	int ret;

	ret = issuer_token(key, &claims, entry->token);
	if (ret) {
		pr_err("%s: cannot sign a token for the service at %s: %s",
		       command, entry->url, strerror(-ret));
		return ret;
	}
	ret = service_session(command, entry, "",
			      "its policy names another issuer or audience, its key file lacks the key of `shirudo backend issuer jwks`, or its clock is not this host's",
			      &answer);
	if (ret)
		return ret;
	if (strcmp(answer.tenant, claims.tenant) ||
	    strcmp(answer.operator, claims.operator) ||
	    strcmp(answer.audience, claims.audience) ||
	    answer.expires != claims.expires) {
		pr_err("%s: the service at %s did not answer with the session of the token it was sent",
		       command, entry->url);
		return -EACCES;
	}
	entry->expires = claims.expires;
	return 0;
}

static int sign_tokens(const char *command, struct session *session)
{
	__u64 now = (__u64)time(NULL);
	struct issuer_key *key;
	int ret;
	size_t i;

	ret = issuer_key_open(command, session->key, &key);
	for (i = 0; i < SESSION_SERVICES && !ret; i++) {
		if (session->service[i].url[0])
			ret = sign_for_service(command, key, session,
					       &session->service[i], now);
	}
	issuer_key_free(key);
	return ret;
}

/*
 * Log the account of token in at the tree service, which makes it a
 * tenant where it has none and the service makes tenants. 0, or a
 * negative errno once reported.
 */
static int account_login(const char *command,
			 const struct session_entry *entry, const char *token)
{
	struct call_request request = {
		.method = "POST", .path = "/v1/login",
	};
	struct call_service service = {
		.url = entry->url, .ca_file = entry->ca[0] ? entry->ca : NULL,
	};
	struct http_reply reply = {};
	int ret;

	ret = call_exchange(command, &service, token, &request, &reply);
	if (ret)
		goto out;
	if (reply.status == 201)
		pr_info("%s: the tree service made a tenant for the account",
			command);
	else if (reply.status == 401)
		pr_err("%s: the service at %s does not take the token: its policy names another issuer or audience than the token has, or it lacks the provider's key",
		       command, entry->url);
	else if (reply.status != 200)
		call_refused(command, &reply);
	ret = reply.status == 200 || reply.status == 201 ? 0 : -EACCES;
out:
	http_reply_free(&reply);
	return ret;
}

/*
 * Keep the provider's tokens once every service of the session takes
 * the access token, with the tenant and the operator the services read
 * from it or give its account, which have to be the same at each. The
 * tenant the session names, of --tenant or of an earlier login, is the
 * one asked for.
 */
static int try_tokens(const char *command, struct session *session,
		      const struct oidc_tokens *tokens)
{
	struct session_answer answer;
	bool first = true;
	size_t i;
	int ret;

	for (i = 0; i < SESSION_SERVICES; i++) {
		struct session_entry *entry = &session->service[i];

		if (!entry->url[0])
			continue;
		memcpy(entry->token, tokens->access, sizeof(entry->token));
		ret = service_session(command, entry, session->tenant,
				      "its policy names another issuer or audience than the token has, it lacks the provider's key, or the token has no tenant",
				      &answer);
		if (ret)
			return ret;
		if (!first && (strcmp(answer.tenant, session->tenant) ||
			       strcmp(answer.operator, session->operator))) {
			pr_err("%s: the services do not read the same tenant and operator from the token",
			       command);
			return -EACCES;
		}
		first = false;
		memcpy(session->tenant, answer.tenant, sizeof(session->tenant));
		memcpy(session->operator, answer.operator,
		       sizeof(session->operator));
		memcpy(entry->audience, answer.audience,
		       sizeof(entry->audience));
		entry->expires = answer.expires;
	}
	memcpy(session->refresh, tokens->refresh, sizeof(session->refresh));
	return 0;
}

/*
 * try_tokens() on a copy: a session whose new token a service refuses
 * keeps the token it has, which a command may still make its call with.
 */
static int take_tokens(const char *command, struct session *session,
		       const struct oidc_tokens *tokens)
{
	struct session *next = session_new();
	int ret;

	if (!next)
		return -ENOMEM;
	*next = *session;
	ret = try_tokens(command, next, tokens);
	if (!ret)
		*session = *next;
	session_free(next);
	return ret;
}

/*
 * Tokens of the provider: for the refresh token where the session has
 * one the provider still takes, and with ask set from the user anew
 * where it has none.
 */
static int provider_tokens(const char *command, struct session *session,
			   bool ask)
{
	struct oidc_provider provider = {
		.issuer = session->issuer, .client_id = session->client_id,
		.scope = session->scope,
		.ca_file = session->issuer_ca[0] ? session->issuer_ca : NULL,
	};
	struct oidc_tokens tokens;
	int ret = -ETIMEDOUT;

	if (session->refresh[0])
		ret = oidc_refresh(command, &provider, session->refresh,
				   &tokens);
	if ((ret == -ETIMEDOUT || ret == -EACCES) && ask)
		ret = oidc_login(command, &provider, &tokens);
	if (!ret && ask && session->service[SESSION_TREE].url[0])
		ret = account_login(command, &session->service[SESSION_TREE],
				    tokens.access);
	if (!ret)
		ret = take_tokens(command, session, &tokens);
	memzero_explicit(&tokens, sizeof(tokens));
	return ret;
}

int backend_session_refresh(const char *command, struct session *session)
{
	int ret;

	if (session->method != SESSION_DEVICE || !session->refresh[0])
		return -ENOKEY;
	ret = provider_tokens(command, session, false);
	if (ret == -ETIMEDOUT || ret == -EACCES)
		return -ENOKEY;
	if (!ret)
		ret = session_write(command, session);
	return ret;
}

bool backend_session_stale(const struct session_entry *entry)
{
	return entry->expires <= (__u64)time(NULL) + LOGIN_REFRESH_AHEAD;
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

/* Get a token for every service of the session and keep it. */
static int login_run(const char *command, struct session *session)
{
	int ret;

	if (session->method == SESSION_KEY)
		ret = sign_tokens(command, session);
	else
		ret = provider_tokens(command, session, true);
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
	if (given && !value[LOGIN_KEY] == !value[LOGIN_CLIENT_ID]) {
		opt_usage(&p, "takes --client-id <id> or --key <issuer.pem> with its other options, or none of them to log in again");
		return EXIT_USAGE;
	}
	session = session_new();
	if (!session)
		return 1;
	if (value[LOGIN_KEY]) {
		status = login_with_key(&p, value, ttl, session);
	} else if (value[LOGIN_CLIENT_ID]) {
		status = login_with_provider(&p, value, session);
	} else {
		ret = session_read(p.command, session);
		if (ret == -ENOENT)
			pr_err("%s: no session to log in again from: give --client-id <id> or --key <issuer.pem> and the options that go with it",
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

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * `shirudo backend tenant`: the tenant tokens of the tree service, the
 * secret every node of a tenant sends. The service makes one and keeps
 * its digest; the token goes into a file for the config image.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "backend.h"
#include "call.h"
#include "util/help.h"
#include "util/hex.h"
#include "util/http.h"
#include "util/io.h"
#include "util/json.h"
#include "util/log.h"
#include "util/options.h"

#define TENANT_TOKENS	"/v1/tenant-tokens"
#define TENANT_SERVICE	"--service https://trees.example.com:8445 \\\n" \
			"      --token-file operator.token"

/* A tenant token is 22 to 256 characters, as the services take one. */
#define TOKEN_MIN	22u
#define TOKEN_MAX	256u
#define DIGEST_HEX_LEN	64u

static const struct help_item tenant_verbs[] = {
	{ "token", "have the service make a tenant token and write it to a file" },
	{ "list", "print the digests of the tenant's tokens" },
	{ "get", "print what the service keeps of a token" },
	{ "retire", "end a token an operator made and print what was kept of it" },
};

static const struct help_section tenant_sections[] = {
	HELP_ITEMS("subcommands:", tenant_verbs),
};

enum token_opt {
	TOKEN_OUTPUT = CALL_OPTS_END,
};

static const struct opt_spec token_opts[] = {
	CALL_OPTS,
	[TOKEN_OUTPUT] = { "--output", 'o', 0, "<path>",
		"the new file the token goes to, or - for standard output" },
};

static const struct opt_spec named_opts[] = { CALL_OPTS };
static const struct opt_spec list_opts[] = { CALL_LIST_OPTS };

static const struct help_section token_sections[] = {
	HELP_OPTIONS("options:", token_opts),
};

static const struct help_section named_sections[] = {
	HELP_OPTIONS("options:", named_opts),
};

static const struct help_section list_sections[] = {
	HELP_OPTIONS("options:", list_opts),
};

static const struct help tenant_help = {
	.usage	    = "shirudo backend tenant <token|list|get|retire> [options]",
	.summary    = "The tenant tokens of the tenant of the operator's token. "
		      "A node sends\nits tenant's token when it enrolls, when "
		      "it asks for its tree and with\nits telemetry. The "
		      "service keeps the SHA-256 of a token, never the token.",
	.sections   = tenant_sections,
	.n_sections = ARRAY_SIZE(tenant_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend login --key issuer.pem "
		      "--issuer backend.example.com \\\n"
		      "      --tenant acme --operator alice "
		      "--tree https://trees.example.com:8445\n"
		      "  shirudo backend tenant token "
		      "--output config/etc/shirudo/tenant-token\n",
};

static const struct help token_help = {
	.usage	    = "shirudo backend tenant token --output <path> "
		      "[--service <url>]\n"
		      "                                    "
		      "[--token-file <path>] [--ca <path>]",
	.summary    = "Have the service make a token for the tenant: POST "
		      "/v1/tenant-tokens.\nThe token goes to a new file only "
		      "you can read, for the config image of\nthe tenant's "
		      "nodes, and its digest is printed. The service cannot "
		      "give\nthe token again: one that is lost is retired "
		      "and made anew.",
	.sections   = token_sections,
	.n_sections = ARRAY_SIZE(token_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend tenant token "
		      "--output config/etc/shirudo/tenant-token\n",
};

static const struct help list_help = {
	.usage	    = "shirudo backend tenant list --service <url> "
		      "--token-file <path> [--ca <path>]\n"
		      "                            [--after <name>] [--limit <n>]",
	.summary    = "Print the digests of the tenant's tokens, with who "
		      "made each: GET\n/v1/tenant-tokens. An answer that does "
		      "not hold them all has a \"next\"\nmember, the digest "
		      "to pass to --after for the rest.",
	.sections   = list_sections,
	.n_sections = ARRAY_SIZE(list_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend tenant list " TENANT_SERVICE "\n",
};

static const struct help get_help = {
	.usage	    = "shirudo backend tenant get <digest> --service <url> "
		      "--token-file <path>\n"
		      "                           [--ca <path>]",
	.summary    = "Print what the service keeps of a token: GET "
		      "/v1/tenant-tokens/<digest>.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend tenant get <digest> " TENANT_SERVICE "\n",
};

static const struct help retire_help = {
	.usage	    = "shirudo backend tenant retire <digest> --service <url> "
		      "--token-file <path>\n"
		      "                              [--ca <path>]",
	.summary    = "End a token an operator made: DELETE "
		      "/v1/tenant-tokens/<digest>. A node\nthat sends it is "
		      "then a node without a token. The service refuses a\n"
		      "token of the enrollment service's policy, with status "
		      "409.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend tenant retire <digest> "
		      TENANT_SERVICE "\n",
};

/* Where the token of a reply goes. */
struct token_file {
	const char	*path;
	int		fd;
};

static bool token_valid(const char *token)
{
	size_t len = strlen(token), i;

	if (len < TOKEN_MIN || len > TOKEN_MAX)
		return false;
	for (i = 0; i < len; i++) {
		char c = token[i];
		bool mark = c == '-' || c == '.' || c == '_' || c == '~' ||
			    c == '+' || c == '/' || c == '=';

		if (!mark && !(c >= '0' && c <= '9') &&
		    !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z'))
			return false;
	}
	return true;
}

/* The token and the digest of a reply that made one; false for another. */
static bool token_parse(const struct http_reply *reply,
			char token[TOKEN_MAX + 1],
			char digest[DIGEST_HEX_LEN + 1])
{
	struct json_field fields[] = {
		{ .key = "token", .type = JSON_T_STRING, .dst = token,
		  .dst_cap = TOKEN_MAX + 1 },
		{ .key = "token_sha256", .type = JSON_T_STRING, .dst = digest,
		  .dst_cap = DIGEST_HEX_LEN + 1 },
	};

	token[0] = '\0';
	digest[0] = '\0';
	return !json_parse(reply->body, reply->len, fields,
			   ARRAY_SIZE(fields)) &&
	       token_valid(token) && strlen(digest) == DIGEST_HEX_LEN &&
	       hex_is_lower(digest, DIGEST_HEX_LEN);
}

/*
 * The digest alone, of a reply whose token is of no use: the service
 * made that token all the same, and the digest is what retires it.
 */
static bool digest_parse(const struct http_reply *reply,
			 char digest[DIGEST_HEX_LEN + 1])
{
	struct json_field fields[] = {
		{ .key = "token_sha256", .type = JSON_T_STRING, .dst = digest,
		  .dst_cap = DIGEST_HEX_LEN + 1 },
	};

	digest[0] = '\0';
	return !json_parse(reply->body, reply->len, fields,
			   ARRAY_SIZE(fields)) &&
	       strlen(digest) == DIGEST_HEX_LEN &&
	       hex_is_lower(digest, DIGEST_HEX_LEN);
}

/*
 * A new file at path that the user alone reads. One that is there is
 * left as it is: it may hold the only copy of a token.
 */
static int token_file_open(const struct opt_parser *p, struct token_file *file)
{
	if (!strcmp(file->path, "-")) {
		file->fd = STDOUT_FILENO;
		return 0;
	}
	file->fd = open(file->path,
			O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
			0600);
	if (file->fd >= 0)
		return 0;
	if (errno == EEXIST)
		pr_err("%s: %s is there already: name a new file, or remove it once no node needs its token",
		       p->command, file->path);
	else
		pr_err("%s: cannot create %s: %s", p->command, file->path,
		       strerror(errno));
	return -1;
}

/* Remove a file that is still open: it did not get its token. */
static void token_file_drop(struct token_file *file)
{
	if (file->fd < 0 || file->fd == STDOUT_FILENO)
		return;
	close(file->fd);
	unlink(file->path);
	file->fd = -1;
}

/*
 * The token into the file, which is closed here: an error that only
 * close reports is one of the write.
 */
static int token_write(struct token_file *file, const char *token)
{
	int ret = write_complete(file->fd, token, strlen(token));

	if (!ret)
		ret = write_complete(file->fd, "\n", 1);
	if (file->fd == STDOUT_FILENO)
		return ret;
	if (!ret && fsync(file->fd))
		ret = -errno;
	if (close(file->fd) && !ret)
		ret = -errno;
	file->fd = -1;
	if (ret)
		unlink(file->path);
	return ret;
}

/* The reply to the call that makes a token: the token into its file. */
static int token_take(const struct opt_parser *p,
		      const struct http_reply *reply, void *arg)
{
	char token[TOKEN_MAX + 1], digest[DIGEST_HEX_LEN + 1];
	struct token_file *file = arg;
	int status = 1;
	int ret;

	if (reply->status != 201) {
		call_refused(p->command, reply);
		return 1;
	}
	if (!token_parse(reply, token, digest)) {
		if (digest_parse(reply, digest))
			pr_err("%s: the service's reply holds no tenant token; the service made one: retire %s",
			       p->command, digest);
		else
			pr_err("%s: the service's reply holds no tenant token and its digest; the service made one: find it with `shirudo backend tenant list`",
			       p->command);
		goto out;
	}
	ret = token_write(file, token);
	if (ret) {
		pr_err("%s: cannot write the token to %s: %s; the service made it: retire %s",
		       p->command, file->path, strerror(-ret), digest);
		goto out;
	}
	if (file->fd != STDOUT_FILENO) {
		printf("%-22s %s\n", "Token file:", file->path);
		printf("%-22s %s\n", "Token digest:", digest);
	}
	status = 0;
out:
	memzero_explicit(token, sizeof(token));
	return status;
}

static int tenant_token(int argc, const char **argv)
{
	struct token_file file = { .fd = -1 };
	struct call_request request = {
		.method = "POST", .path = TENANT_TOKENS, .body = "",
		.take = token_take, .arg = &file,
	};
	struct call_service service = {};
	struct opt_parser p;
	int status;
	int opt;

	OPT_INIT(&p, "backend tenant token", token_opts, &token_help, argc,
		 argv, 0);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		if (opt == OPT_DONE)
			return 0;
		if (opt == OPT_ARG)
			opt_usage(&p, "unexpected argument '%s'", p.value);
		if (opt < 0)
			return EXIT_USAGE;
		if (opt == TOKEN_OUTPUT)
			file.path = p.value;
		else
			call_option(&service, &p, opt);
	}
	if (!file.path) {
		opt_usage(&p, "takes --output <path>");
		return EXIT_USAGE;
	}
	if (token_file_open(&p, &file))
		return 1;
	status = call_run(&p, &service, &request);
	token_file_drop(&file);
	return status;
}

int backend_tenant(int argc, const char **argv)
{
	struct call_words words = {
		.collection = TENANT_TOKENS, .what = "<digest>",
	};
	const char *sub;

	if (argc < 2) {
		print_help(&tenant_help);
		return EXIT_USAGE;
	}
	if (is_help(argv[1])) {
		print_help(&tenant_help);
		return 0;
	}
	if (is_list_cmds(argv[1])) {
		print_subcmd_list(tenant_verbs, ARRAY_SIZE(tenant_verbs));
		return 0;
	}
	sub = resolve_subcommand("backend tenant", argv[1], tenant_verbs,
				 ARRAY_SIZE(tenant_verbs));
	if (!sub)
		return EXIT_USAGE;
	argc -= 2;
	argv += 2;
	if (!strcmp(sub, "token"))
		return tenant_token(argc, argv);
	if (!strcmp(sub, "list")) {
		words.command = "backend tenant list";
		words.help = &list_help;
		return call_list(&words, argc, argv);
	}
	if (!strcmp(sub, "get")) {
		words.command = "backend tenant get";
		words.help = &get_help;
		words.method = "GET";
	} else {
		words.command = "backend tenant retire";
		words.help = &retire_help;
		words.method = "DELETE";
	}
	return call_named(&words, argc, argv);
}

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * `shirudo backend sbom`: the SBOM service, which keeps the SBOM of each
 * image a tenant runs and the vulnerabilities a scan found in it.
 */

#include <errno.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "backend.h"
#include "call.h"
#include "util/help.h"
#include "util/io.h"
#include "util/log.h"
#include "util/malloc.h"
#include "util/options.h"

/* The largest SBOM a put reads; the service's policy sets its own limit. */
#define SBOM_FILE_MAX	(64u * 1024u * 1024u)
#define ROOT_HEX_LEN	64u

/* What an option of a command gives, whatever its index in the table. */
enum sbom_opt {
	SBOM_ROOT,
	SBOM_FILE,
	SBOM_BUILT_AT,
	SBOM_AFTER,
	SBOM_LIMIT,
};

/* The options a command has after those of every call, at most three. */
#define SBOM_OWN_OPTS	3

#define SBOM_ROOT_OPT							\
	{ "--root", 0, 0, "<hex>",					\
	  "the dm-verity root of the image, 64 hex digits, for an image built with one" }

static const struct opt_spec image_opts[] = { CALL_OPTS, SBOM_ROOT_OPT };

static const enum sbom_opt image_gives[SBOM_OWN_OPTS] = { SBOM_ROOT };

static const struct opt_spec put_opts[] = {
	CALL_OPTS,
	SBOM_ROOT_OPT,
	{ "--sbom", 0, 0, "<path>", "the CycloneDX JSON SBOM of the image" },
	{ "--built-at", 0, 0, "<time>",
	  "when the image was built, YYYY-MM-DDThh:mm:ssZ, now unless given" },
};

static const enum sbom_opt put_gives[SBOM_OWN_OPTS] = {
	SBOM_ROOT, SBOM_FILE, SBOM_BUILT_AT,
};

static const struct opt_spec findings_opts[] = {
	CALL_OPTS,
	SBOM_ROOT_OPT,
	{ "--after", 0, 0, "<next>",
	  "answer with the findings after this one, the \"next\" of the answer before" },
	{ "--limit", 0, 0, "<n>",
	  "answer with at most this many findings, 1 to 9999" },
};

static const enum sbom_opt findings_gives[SBOM_OWN_OPTS] = {
	SBOM_ROOT, SBOM_AFTER, SBOM_LIMIT,
};

static const struct opt_spec list_opts[] = {
	CALL_OPTS,
	{ "--after", 0, 0, "<next>",
	  "answer with the images after <image-id>/<image-version>/<root>, a - for no root" },
	{ "--limit", 0, 0, "<n>",
	  "answer with at most this many images, 1 to 9999" },
};

static const enum sbom_opt list_gives[SBOM_OWN_OPTS] = {
	SBOM_AFTER, SBOM_LIMIT,
};

static const struct help_item sbom_subcmds[] = {
	{ "put", "store the SBOM of an image, once" },
	{ "get", "print the record of an image and the state of its scan" },
	{ "delete", "delete an image's SBOM and record, and print the record" },
	{ "list", "print the tenant's images in the order of their names" },
	{ "findings", "print the vulnerabilities the newest scan found in an image" },
};

static const struct help_section sbom_sections[] = {
	HELP_ITEMS("subcommands:", sbom_subcmds),
};

static const struct help_section image_sections[] = {
	HELP_OPTIONS("options:", image_opts),
};

static const struct help_section put_sections[] = {
	HELP_OPTIONS("options:", put_opts),
};

static const struct help_section findings_sections[] = {
	HELP_OPTIONS("options:", findings_opts),
};

static const struct help_section list_sections[] = {
	HELP_OPTIONS("options:", list_opts),
};

#define SBOM_SERVICE	"--service https://sboms.example.com:8447 \\\n" \
			"      --token-file operator.token"

static const struct help sbom_help = {
	.usage	    = "shirudo backend sbom <put|get|delete|list|findings> "
		      "[options]",
	.summary    = "The images the SBOM service knows for the tenant of the "
		      "token: the SBOM\nof each, and the vulnerabilities the "
		      "backend's scan found in it.",
	.sections   = sbom_sections,
	.n_sections = ARRAY_SIZE(sbom_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend sbom list " SBOM_SERVICE "\n",
};

static const struct help put_help = {
	.usage	    = "shirudo backend sbom put <image-id> <image-version> "
		      "--sbom <path>\n"
		      "                            [--root <hex>] "
		      "[--built-at <time>]\n"
		      "                            --service <url> "
		      "--token-file <path> [--ca <path>]",
	.summary    = "Store the SBOM of an image: "
		      "PUT /v1/sboms/<image-id>/<image-version>.\nAn image is "
		      "stored once: the same SBOM again changes nothing, and "
		      "another\nSBOM for it is refused. Prints the record of "
		      "the image, which is pending\nuntil the backend's next "
		      "scan.",
	.sections   = put_sections,
	.n_sections = ARRAY_SIZE(put_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend sbom put edge-os 2026.11.2 "
		      "--sbom edge-os.cdx.json \\\n"
		      "      " SBOM_SERVICE "\n",
};

static const struct help get_help = {
	.usage	    = "shirudo backend sbom get <image-id> <image-version> "
		      "[--root <hex>]\n"
		      "                            --service <url> "
		      "--token-file <path> [--ca <path>]",
	.summary    = "Print the record of an image: "
		      "GET /v1/sboms/<image-id>/<image-version>.",
	.sections   = image_sections,
	.n_sections = ARRAY_SIZE(image_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend sbom get edge-os 2026.11.2 "
		      SBOM_SERVICE "\n",
};

static const struct help delete_help = {
	.usage	    = "shirudo backend sbom delete <image-id> <image-version> "
		      "[--root <hex>]\n"
		      "                               --service <url> "
		      "--token-file <path> [--ca <path>]",
	.summary    = "Delete the SBOM and the record of an image: "
		      "DELETE /v1/sboms/<image-id>/<image-version>.\n"
		      "Prints the record as it was.",
	.sections   = image_sections,
	.n_sections = ARRAY_SIZE(image_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend sbom delete edge-os 2026.11.2 "
		      SBOM_SERVICE "\n",
};

static const struct help findings_help = {
	.usage	    = "shirudo backend sbom findings <image-id> <image-version> "
		      "[--root <hex>]\n"
		      "                                 [--after <next>] "
		      "[--limit <n>]\n"
		      "                                 --service <url> "
		      "--token-file <path> [--ca <path>]",
	.summary    = "Print the vulnerabilities the newest scan found in an "
		      "image:\nGET /v1/sboms/<image-id>/<image-version>/findings. "
		      "An image no scan has\nread yet has none. An answer cut "
		      "at the limit has a \"next\", which\n--after takes as it "
		      "is.",
	.sections   = findings_sections,
	.n_sections = ARRAY_SIZE(findings_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend sbom findings edge-os 2026.11.2 "
		      SBOM_SERVICE "\n",
};

static const struct help list_help = {
	.usage	    = "shirudo backend sbom list [--after <next>] "
		      "[--limit <n>]\n"
		      "                            --service <url> "
		      "--token-file <path> [--ca <path>]",
	.summary    = "Print the tenant's images: GET /v1/sboms.",
	.sections   = list_sections,
	.n_sections = ARRAY_SIZE(list_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend sbom list " SBOM_SERVICE "\n",
};

/* What a command is asked for, as its options and arguments give it. */
struct sbom_call {
	struct call_service	service;
	const char		*image_id;
	const char		*image_version;
	const char		*root;
	const char		*file;
	const char		*built_at;
	const char		*after;
	const char		*limit;
};

/* Whether text is made of bytes of allowed and of letters and digits. */
static bool made_of(const char *text, const char *allowed)
{
	size_t i;

	for (i = 0; text[i]; i++) {
		char c = text[i];

		if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
		    !(c >= '0' && c <= '9') && !strchr(allowed, c))
			return false;
	}
	return i > 0;
}

/* An image's id or version, which the service holds to the same form. */
static bool segment_valid(const char *segment)
{
	return segment[0] != '.' && made_of(segment, "._~+-");
}

static bool root_valid(const char *root)
{
	size_t i;

	for (i = 0; root[i]; i++) {
		char c = root[i];

		if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f'))
			return false;
	}
	return i == ROOT_HEX_LEN;
}

/* Take the options and arguments of a command; false once reported. */
static bool sbom_parse(struct opt_parser *p, struct sbom_call *call,
		       const enum sbom_opt *gives, bool image, int *status)
{
	enum sbom_opt given;
	int opt;

	*status = EXIT_USAGE;
	for (opt = opt_next(p); opt != OPT_END; opt = opt_next(p)) {
		if (opt == OPT_DONE) {
			*status = 0;
			return false;
		}
		if (opt == OPT_ARG && image && !call->image_id) {
			call->image_id = p->value;
			continue;
		}
		if (opt == OPT_ARG && image && !call->image_version) {
			call->image_version = p->value;
			continue;
		}
		if (opt == OPT_ARG)
			opt_usage(p, image ?
				  "takes one <image-id> and one <image-version>" :
				  "unexpected argument '%s'", p->value);
		if (opt < 0)
			return false;
		if (call_option(&call->service, p, opt))
			continue;
		given = gives[opt - CALL_OPTS_END];
		if (given == SBOM_ROOT)
			call->root = p->value;
		else if (given == SBOM_FILE)
			call->file = p->value;
		else if (given == SBOM_BUILT_AT)
			call->built_at = p->value;
		else if (given == SBOM_AFTER)
			call->after = p->value;
		else
			call->limit = p->value;
	}
	if (image && !call->image_version) {
		opt_usage(p, "takes an <image-id> and an <image-version>");
		return false;
	}
	return true;
}

/* Whether what the options gave has the form the service takes. */
static bool sbom_valid(const struct opt_parser *p, const struct sbom_call *call)
{
	__u64 n = 0;

	if (call->image_id && !segment_valid(call->image_id)) {
		opt_usage(p, "'%s' is not an <image-id>", call->image_id);
		return false;
	}
	if (call->image_version && !segment_valid(call->image_version)) {
		opt_usage(p, "'%s' is not an <image-version>",
			  call->image_version);
		return false;
	}
	if (call->root && !root_valid(call->root)) {
		opt_usage(p, "--root takes 64 lowercase hex digits");
		return false;
	}
	if (call->built_at && !made_of(call->built_at, "-:")) {
		opt_usage(p, "--built-at takes YYYY-MM-DDThh:mm:ssZ");
		return false;
	}
	/* A place is a "next" as it was printed, percent-encoding included. */
	if (call->after && !made_of(call->after, "._~+-/%")) {
		opt_usage(p, "--after takes the \"next\" of the answer before, not '%s'",
			  call->after);
		return false;
	}
	if (call->limit && (call->limit[0] == '0' ||
			    parse_u64(call->limit, strlen(call->limit), 9999,
				      &n) || !n)) {
		opt_usage(p, "--limit takes 1 to 9999, not '%s'", call->limit);
		return false;
	}
	return true;
}

/* One more member of a query string at the end of path. */
static bool query_add(char *path, bool *asked, const char *key,
		      const char *value)
{
	size_t len = strlen(path);

	if (!value)
		return true;
	if (strsprintf(path + len, CALL_PATH_MAX - len, "%c%s=%s",
		       *asked ? '&' : '?', key, value) < 0)
		return false;
	*asked = true;
	return true;
}

/* The path of a call with its query string, into path of CALL_PATH_MAX. */
static bool sbom_path(const struct opt_parser *p, const struct sbom_call *call,
		      const char *under, char *path)
{
	bool asked = false;
	int len;

	if (call->image_id)
		len = strsprintf(path, CALL_PATH_MAX, "/v1/sboms/%s/%s%s",
				 call->image_id, call->image_version, under);
	else
		len = strsprintf(path, CALL_PATH_MAX, "/v1/sboms");
	if (len < 0 || !query_add(path, &asked, "root", call->root) ||
	    !query_add(path, &asked, "built_at", call->built_at) ||
	    !query_add(path, &asked, "after", call->after) ||
	    !query_add(path, &asked, "limit", call->limit)) {
		opt_usage(p, "the names and options are longer than a call takes");
		return false;
	}
	return true;
}

/* A command that makes one call without a body. */
struct sbom_words {
	const char		*command;
	const struct opt_spec	*opts;
	size_t			n_opts;
	const enum sbom_opt	*gives;
	const struct help	*help;
	const char		*method;
	const char		*under;		/* after the image's path */
	bool			image;		/* takes the image's names */
};

static int sbom_call(const struct sbom_words *words, int argc,
		     const char **argv)
{
	struct call_request request = { .method = words->method };
	struct sbom_call call = {};
	char path[CALL_PATH_MAX];
	struct opt_parser p;
	int status;

	opt_init(&p, words->command, words->opts, words->n_opts, words->help,
		 argc, argv, 0);
	if (!sbom_parse(&p, &call, words->gives, words->image, &status))
		return status;
	if (!sbom_valid(&p, &call) ||
	    !sbom_path(&p, &call, words->under, path))
		return EXIT_USAGE;
	request.path = path;
	/* The service removes an image from its store before it answers. */
	request.slow = !strcmp(words->method, "DELETE");
	return call_run(&p, &call.service, &request);
}

static int sbom_put(int argc, const char **argv)
{
	struct call_request request = { .method = "PUT", .slow = true };
	struct sbom_call call = {};
	char path[CALL_PATH_MAX];
	struct opt_parser p;
	char *sbom = NULL;
	size_t len = 0;
	int status, ret;

	OPT_INIT(&p, "backend sbom put", put_opts, &put_help, argc, argv, 0);
	if (!sbom_parse(&p, &call, put_gives, true, &status))
		return status;
	if (!call.file) {
		opt_usage(&p, "takes --sbom <path>");
		return EXIT_USAGE;
	}
	if (!sbom_valid(&p, &call) || !sbom_path(&p, &call, "", path))
		return EXIT_USAGE;
	ret = read_file(call.file, SBOM_FILE_MAX, &sbom, &len);
	if (ret) {
		pr_err("%s: cannot read the SBOM %s: %s", p.command, call.file,
		       ret == -EFBIG ? "it is larger than 64 MiB" :
		       strerror(-ret));
		return 1;
	}
	request.path = path;
	request.body = sbom;
	request.len = len;
	status = call_run(&p, &call.service, &request);
	xfree(sbom, len + 1);
	return status;
}

int backend_sbom(int argc, const char **argv)
{
	static const struct sbom_words get = {
		.command = "backend sbom get", .opts = image_opts,
		.n_opts = ARRAY_SIZE(image_opts), .gives = image_gives,
		.help = &get_help, .method = "GET", .under = "", .image = true,
	};
	static const struct sbom_words delete = {
		.command = "backend sbom delete", .opts = image_opts,
		.n_opts = ARRAY_SIZE(image_opts), .gives = image_gives,
		.help = &delete_help, .method = "DELETE", .under = "",
		.image = true,
	};
	static const struct sbom_words findings = {
		.command = "backend sbom findings", .opts = findings_opts,
		.n_opts = ARRAY_SIZE(findings_opts), .gives = findings_gives,
		.help = &findings_help, .method = "GET", .under = "/findings",
		.image = true,
	};
	static const struct sbom_words list = {
		.command = "backend sbom list", .opts = list_opts,
		.n_opts = ARRAY_SIZE(list_opts), .gives = list_gives,
		.help = &list_help, .method = "GET", .under = "",
	};
	const char *sub;

	if (argc < 2) {
		print_help(&sbom_help);
		return EXIT_USAGE;
	}
	if (is_help(argv[1])) {
		print_help(&sbom_help);
		return 0;
	}
	if (is_list_cmds(argv[1])) {
		print_subcmd_list(sbom_subcmds, ARRAY_SIZE(sbom_subcmds));
		return 0;
	}
	sub = resolve_subcommand("backend sbom", argv[1], sbom_subcmds,
				 ARRAY_SIZE(sbom_subcmds));
	if (!sub)
		return EXIT_USAGE;
	argc -= 2;
	argv += 2;
	if (!strcmp(sub, "put"))
		return sbom_put(argc, argv);
	if (!strcmp(sub, "get"))
		return sbom_call(&get, argc, argv);
	if (!strcmp(sub, "delete"))
		return sbom_call(&delete, argc, argv);
	if (!strcmp(sub, "findings"))
		return sbom_call(&findings, argc, argv);
	return sbom_call(&list, argc, argv);
}

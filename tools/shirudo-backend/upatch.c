// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * `shirudo backend upatch` and `publication`: the API of the upatch
 * service, which keeps a tenant's catalog of upatches and publishes
 * its trees.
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
#include "util/crypto.h"
#include "util/help.h"
#include "util/hex.h"
#include "util/http.h"
#include "util/io.h"
#include "util/json.h"
#include "util/log.h"
#include "util/malloc.h"
#include "util/options.h"

/* The service takes at most 16 advisories, accepted trees and sources. */
#define LIST_MAX	16

#define UPATCH_SERVICE	"--service https://upatches.example.com:8446 \\\n" \
			"      --token-file operator.token"

static const struct opt_spec named_opts[] = { CALL_OPTS };
static const struct opt_spec list_opts[] = { CALL_LIST_OPTS };

static const struct help_section named_sections[] = {
	HELP_OPTIONS("options:", named_opts),
};

static const struct help_section list_sections[] = {
	HELP_OPTIONS("options:", list_opts),
};

/* Up to LIST_MAX values of an option that is given once for each. */
struct values {
	const char	*value[LIST_MAX];
	size_t		n;
};

static bool values_add(const struct opt_parser *p, struct values *values)
{
	if (values->n == LIST_MAX) {
		opt_usage(p, "%s is given more than %d times",
			  p->specs[p->opt].name, LIST_MAX);
		return false;
	}
	values->value[values->n++] = p->value;
	return true;
}

static void values_emit(struct json_emit *e, const char *member,
			const struct values *values)
{
	size_t i;

	if (!values->n)
		return;
	json_arr_open(e, member);
	for (i = 0; i < values->n; i++)
		json_str_value(e, values->value[i]);
	json_arr_close(e);
}

/* ----- a selector, written again as the emitter writes JSON ------ */

struct selector {
	struct json_emit	*e;
	__u32			depth;
	bool			object;
};

static int selector_open(void *ctx, bool array)
{
	struct selector *s = ctx;

	if (!s->depth++)
		s->object = !array;
	if (array)
		json_arr_open_value(s->e);
	else
		json_obj_value_open(s->e);
	return 0;
}

static int selector_close(void *ctx, bool array)
{
	struct selector *s = ctx;

	s->depth--;
	if (array)
		json_arr_close(s->e);
	else
		json_obj_close(s->e);
	return 0;
}

static int selector_key(void *ctx, const char *key)
{
	struct selector *s = ctx;

	json_key(s->e, key);
	return 0;
}

static int selector_string(void *ctx, const char *text)
{
	struct selector *s = ctx;

	if (!s->depth)
		return -EINVAL;
	json_str_value(s->e, text);
	return 0;
}

static int selector_number(void *ctx, const char *text, size_t len,
			   bool integer)
{
	struct selector *s = ctx;

	if (!s->depth)
		return -EINVAL;
	json_raw_value(s->e, text, len);
	return 0;
}

static int selector_literal(void *ctx, int value)
{
	const char *text = value > 0 ? "true" : value ? "null" : "false";
	struct selector *s = ctx;

	if (!s->depth)
		return -EINVAL;
	json_raw_value(s->e, text, strlen(text));
	return 0;
}

static const struct json_visitor selector_visitor = {
	.open	 = selector_open,
	.close	 = selector_close,
	.key	 = selector_key,
	.string	 = selector_string,
	.number	 = selector_number,
	.literal = selector_literal,
};

/* The member "selector" from text, which must be one JSON object. */
static int selector_emit(struct json_emit *e, const char *text)
{
	struct selector s = { .e = e };
	int ret;

	json_key(e, "selector");
	ret = json_walk(text, strlen(text), &selector_visitor, &s);
	if (ret)
		return ret;
	return s.object ? 0 : -EINVAL;
}

/* ----- upatch ---------------------------------------------------- */

enum upatch_put_opt {
	UPATCH_REFERENCE = CALL_OPTS_END,
	UPATCH_MANIFEST_DIGEST,
	UPATCH_FIXES,
	UPATCH_SELECTOR,
	UPATCH_DESCRIPTION,
};

static const struct opt_spec upatch_put_opts[] = {
	CALL_OPTS,
	[UPATCH_REFERENCE] = { "--reference", 0, 0, "<ref>",
		"where the package is published, oci://<registry>/<repository>:<version>" },
	[UPATCH_MANIFEST_DIGEST] = { "--manifest-digest", 0, 0, "<digest>",
		"the digest of the package's manifest, sha256:<64-hex>" },
	[UPATCH_FIXES] = { "--fixes", 0, OPT_REPEAT, "<advisory>",
		"an advisory the upatch fixes; give it once for each, at most 16" },
	[UPATCH_SELECTOR] = { "--selector", 0, 0, "<json>",
		"the nodes the upatch is for, a JSON object; default {}" },
	[UPATCH_DESCRIPTION] = { "--description", 0, OPT_EMPTY, "<text>",
		"what the upatch does, at most 1024 bytes" },
};

enum upatch_version_opt {
	UPATCH_VERSION = CALL_OPTS_END,
};

static const struct opt_spec upatch_version_opts[] = {
	CALL_OPTS,
	[UPATCH_VERSION] = { "--version", 0, 0, "<version>",
		"the version of the upatch; default the one put last" },
};

static const struct help_item upatch_subcmds[] = {
	{ "put", "store a version of a upatch in the catalog" },
	{ "get", "print a version of a upatch" },
	{ "delete", "delete a version of a upatch and print it" },
	{ "list", "print the tenant's upatches, each version an entry" },
	{ "certificate", "write the certificate the tenant's trees are signed under" },
};

static const struct help_section upatch_sections[] = {
	HELP_ITEMS("subcommands:", upatch_subcmds),
};

static const struct help_section upatch_put_sections[] = {
	HELP_OPTIONS("options:", upatch_put_opts),
};

static const struct help_section upatch_version_sections[] = {
	HELP_OPTIONS("options:", upatch_version_opts),
};

static const struct help upatch_help = {
	.usage	    = "shirudo backend upatch <put|get|delete|list|certificate> "
		      "[options]",
	.summary    = "The catalog of the upatch service: the upatches the "
		      "tenant of the\ntoken has pushed to a registry and may "
		      "add to a tree it publishes.",
	.sections   = upatch_sections,
	.n_sections = ARRAY_SIZE(upatch_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend upatch list " UPATCH_SERVICE "\n",
};

static const struct help upatch_put_help = {
	.usage	    = "shirudo backend upatch put <id> --reference <ref> "
		      "--manifest-digest <digest>\n"
		      "                           [--fixes <advisory>]... "
		      "[--selector <json>]\n"
		      "                           [--description <text>] "
		      "--service <url>\n"
		      "                           --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Store a version of a upatch in the catalog: PUT "
		      "/v1/upatches/<id>.\nThe version is the tag of the "
		      "reference, and the reference and digest\nare the ones "
		      "`shirudo bpm push` printed. Prints the record as the\n"
		      "service stored it.",
	.sections   = upatch_put_sections,
	.n_sections = ARRAY_SIZE(upatch_put_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend upatch put xfs-fix \\\n"
		      "      --reference oci://registry.example.com/acme/xfs-fix:1.0.0 \\\n"
		      "      --manifest-digest sha256:<64-hex> --fixes CVE-2026-63984 \\\n"
		      "      --selector '{\"architecture\":[\"x86_64\"]}' \\\n"
		      "      " UPATCH_SERVICE "\n",
};

static const struct help upatch_get_help = {
	.usage	    = "shirudo backend upatch get <id> [--version <version>] "
		      "--service <url>\n"
		      "                           --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Print a version of a upatch: GET /v1/upatches/<id>, "
		      "the version put\nlast unless --version names one.",
	.sections   = upatch_version_sections,
	.n_sections = ARRAY_SIZE(upatch_version_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend upatch get xfs-fix --version 1.0.0 \\\n"
		      "      " UPATCH_SERVICE "\n",
};

static const struct help upatch_delete_help = {
	.usage	    = "shirudo backend upatch delete <id> [--version <version>] "
		      "--service <url>\n"
		      "                              --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Delete a version of a upatch from the catalog and "
		      "print it: DELETE\n/v1/upatches/<id>. Without --version "
		      "the upatch must have one version.\nThe service refuses "
		      "a version a tree holds, with status 409.",
	.sections   = upatch_version_sections,
	.n_sections = ARRAY_SIZE(upatch_version_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend upatch delete xfs-fix --version 1.0.0 \\\n"
		      "      " UPATCH_SERVICE "\n",
};

static const struct help upatch_list_help = {
	.usage	    = "shirudo backend upatch list --service <url> "
		      "--token-file <path> [--ca <path>]\n"
		      "                            [--after <id>/<version>] "
		      "[--limit <n>]",
	.summary    = "Print the tenant's upatches, each version an entry: "
		      "GET /v1/upatches.\nAn answer that does not hold them "
		      "all has a \"next\" member, the\n<id>/<version> to pass "
		      "to --after for the rest.",
	.sections   = list_sections,
	.n_sections = ARRAY_SIZE(list_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend upatch list --after xfs-fix/1.0.0 \\\n"
		      "      " UPATCH_SERVICE "\n",
};

/* What `upatch put` was given besides where to call. */
struct upatch_record {
	const char	*reference;
	const char	*manifest_digest;
	const char	*selector;
	const char	*description;
	struct values	fixes;
};

static int upatch_body(const struct upatch_record *record, char *body,
		       size_t size, size_t *len)
{
	struct json_emit e = { .buf = body, .cap = size };
	int ret = 0;

	json_obj_open(&e);
	json_kv_string(&e, "schema", "shirudo.upatch.record/1");
	json_kv_string(&e, "reference", record->reference);
	json_kv_string(&e, "manifest_digest", record->manifest_digest);
	values_emit(&e, "fixes", &record->fixes);
	if (record->selector)
		ret = selector_emit(&e, record->selector);
	if (record->description)
		json_kv_string(&e, "description", record->description);
	json_obj_close(&e);
	*len = e.len;
	return ret ? ret : e.err;
}

static bool upatch_put_option(const struct opt_parser *p, int opt,
			      struct upatch_record *record)
{
	switch (opt) {
	case UPATCH_REFERENCE:
		record->reference = p->value;
		return true;
	case UPATCH_MANIFEST_DIGEST:
		record->manifest_digest = p->value;
		return true;
	case UPATCH_SELECTOR:
		record->selector = p->value;
		return true;
	case UPATCH_DESCRIPTION:
		record->description = p->value;
		return true;
	default:
		return values_add(p, &record->fixes);
	}
}

static int upatch_put(int argc, const char **argv)
{
	struct call_request request = { .method = "PUT" };
	struct upatch_record record = {};
	struct call_service service = {};
	char path[CALL_PATH_MAX];
	char body[CALL_BODY_MAX];
	const char *id = NULL;
	struct opt_parser p;
	int opt;

	OPT_INIT(&p, "backend upatch put", upatch_put_opts, &upatch_put_help,
		 argc, argv, 0);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		if (opt == OPT_DONE)
			return 0;
		if (opt == OPT_ARG && !id) {
			id = p.value;
			continue;
		}
		if (opt == OPT_ARG)
			opt_usage(&p, "takes one <id>");
		if (opt < 0)
			return EXIT_USAGE;
		if (!call_option(&service, &p, opt) &&
		    !upatch_put_option(&p, opt, &record))
			return EXIT_USAGE;
	}
	if (!id || !record.reference || !record.manifest_digest) {
		opt_usage(&p, "takes %s", !id ? "an <id>" : !record.reference ?
			  "--reference <ref>" : "--manifest-digest <digest>");
		return EXIT_USAGE;
	}
	if (!call_path(&p, path, "/v1/upatches", "<id>", id))
		return EXIT_USAGE;
	if (upatch_body(&record, body, sizeof(body), &request.len)) {
		opt_usage(&p, "%s", record.selector ?
			  "--selector takes one JSON object that fits a record" :
			  "the values do not fit a record of the service");
		return EXIT_USAGE;
	}
	request.path = path;
	request.body = body;
	return call_run(&p, &service, &request);
}

/* `upatch get` and `upatch delete`: one <id> and maybe a --version. */
static int upatch_version(const char *command, const struct help *help,
			  const char *method, int argc, const char **argv)
{
	struct call_request request = { .method = method };
	const char *id = NULL, *version = NULL;
	struct call_service service = {};
	char path[CALL_PATH_MAX];
	struct opt_parser p;
	int opt, len;

	OPT_INIT(&p, command, upatch_version_opts, help, argc, argv, 0);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		if (opt == OPT_DONE)
			return 0;
		if (opt == OPT_ARG && !id) {
			id = p.value;
			continue;
		}
		if (opt == OPT_ARG)
			opt_usage(&p, "takes one <id>");
		if (opt < 0)
			return EXIT_USAGE;
		if (!call_option(&service, &p, opt))
			version = p.value;
	}
	if (!id) {
		opt_usage(&p, "takes an <id>");
		return EXIT_USAGE;
	}
	if (!call_path(&p, path, "/v1/upatches", "<id>", id))
		return EXIT_USAGE;
	if (version && !call_name_valid(version)) {
		opt_usage(&p, "'%s' is not a <version>", version);
		return EXIT_USAGE;
	}
	len = (int)strlen(path);
	if (version && strsprintf(path + len, sizeof(path) - (size_t)len,
				  "?version=%s", version) < 0) {
		opt_usage(&p, "the <version> is too long");
		return EXIT_USAGE;
	}
	request.path = path;
	return call_run(&p, &service, &request);
}

enum certificate_opt {
	CERTIFICATE_OUTPUT = CALL_OPTS_END,
};

static const struct opt_spec certificate_opts[] = {
	CALL_OPTS,
	[CERTIFICATE_OUTPUT] = { "--output", 'o', 0, "<cert.der>",
		"the new file the certificate goes to, in DER" },
};

static const struct help_section certificate_sections[] = {
	HELP_OPTIONS("options:", certificate_opts),
};

static const struct help certificate_help = {
	.usage	    = "shirudo backend upatch certificate --output <cert.der> "
		      "--service <url>\n"
		      "                                   --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Write the certificate the service signs the tenant's "
		      "trees under: GET\n/v1/certificate. A target loads those "
		      "trees once its config image names\nthe certificate "
		      "among its BPF signers.",
	.sections   = certificate_sections,
	.n_sections = ARRAY_SIZE(certificate_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend upatch certificate --output cert.der\n"
		      "  shirudo backend upatch certificate --output cert.der \\\n"
		      "      " UPATCH_SERVICE "\n",
};

/* A certificate of an ML-DSA-87 key is under 8 KiB. */
#define CERT_DER_MAX	(16u * 1024u)
#define CERT_B64_SIZE	(CERT_DER_MAX / 3u * 4u + 8u)
#define CERT_SHA256_HEX	(2u * CRYPTO_SHA256_LEN)

/*
 * The certificate of a reply into der, when the reply holds one whose
 * SHA-256 is the digest beside it.
 */
static bool certificate_parse(const struct http_reply *reply, __u8 *der,
			      size_t *len, char digest[CERT_SHA256_HEX + 1])
{
	char *text = xmalloc(CERT_B64_SIZE), hex[CERT_SHA256_HEX + 1];
	struct json_field fields[] = {
		{ .key = "cert_der", .type = JSON_T_STRING, .dst = text,
		  .dst_cap = CERT_B64_SIZE },
		{ .key = "cert_sha256", .type = JSON_T_STRING, .dst = digest,
		  .dst_cap = CERT_SHA256_HEX + 1 },
	};
	__u8 sum[CRYPTO_SHA256_LEN];
	bool whole;

	text[0] = '\0';
	digest[0] = '\0';
	whole = !json_parse(reply->body, reply->len, fields,
			    ARRAY_SIZE(fields)) &&
		!base64_decode(text, strlen(text), der, CERT_DER_MAX, len) &&
		*len && !sha256_buffer(der, *len, sum);
	xfree(text, CERT_B64_SIZE);
	if (!whole)
		return false;
	hex_encode(sum, sizeof(sum), hex);
	return !strcmp(hex, digest);
}

/* A new file at path with the certificate: one that is there stays. */
static int certificate_write(const char *command, const char *path,
			     const __u8 *der, size_t len)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
		      0644);
	int ret;

	if (fd < 0 && errno == EEXIST) {
		pr_err("%s: %s is there already: name a new file", command,
		       path);
		return -EEXIST;
	}
	if (fd < 0) {
		ret = -errno;
		pr_err("%s: cannot create %s: %s", command, path,
		       strerror(errno));
		return ret;
	}
	ret = write_complete(fd, der, len);
	if (!ret && fsync(fd))
		ret = -errno;
	if (close(fd) && !ret)
		ret = -errno;
	if (ret) {
		unlink(path);
		pr_err("%s: cannot write the certificate to %s: %s", command,
		       path, strerror(-ret));
	}
	return ret;
}

/* The reply to the call for the certificate: the DER into its file. */
static int certificate_take(const struct opt_parser *p,
			    const struct http_reply *reply, void *arg)
{
	char digest[CERT_SHA256_HEX + 1];
	const char *path = arg;
	int status = 1;
	size_t len;
	__u8 *der;

	if (reply->status != 200) {
		call_refused(p->command, reply);
		return 1;
	}
	der = xmalloc(CERT_DER_MAX);
	if (!certificate_parse(reply, der, &len, digest)) {
		pr_err("%s: the service's reply holds no certificate with its SHA-256",
		       p->command);
		goto out;
	}
	if (certificate_write(p->command, path, der, len))
		goto out;
	printf("%-22s %s\n", "Certificate file:", path);
	printf("%-22s %s\n", "Certificate sha256:", digest);
	status = 0;
out:
	xfree(der, CERT_DER_MAX);
	return status;
}

static int upatch_certificate(int argc, const char **argv)
{
	struct call_request request = {
		.method = "GET", .path = "/v1/certificate",
		.take = certificate_take,
	};
	struct call_service service = {};
	const char *path = NULL;
	struct opt_parser p;
	int opt;

	OPT_INIT(&p, "backend upatch certificate", certificate_opts,
		 &certificate_help, argc, argv, 0);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		if (opt == OPT_DONE)
			return 0;
		if (opt == OPT_ARG)
			opt_usage(&p, "unexpected argument '%s'", p.value);
		if (opt < 0)
			return EXIT_USAGE;
		if (opt == CERTIFICATE_OUTPUT)
			path = p.value;
		else
			call_option(&service, &p, opt);
	}
	if (!path) {
		opt_usage(&p, "takes --output <cert.der>");
		return EXIT_USAGE;
	}
	request.arg = (void *)path;
	return call_run(&p, &service, &request);
}

int backend_upatch(int argc, const char **argv)
{
	static const struct call_words list = {
		.command = "backend upatch list", .help = &upatch_list_help,
		.collection = "/v1/upatches", .after_version = true,
	};
	const char *sub;

	if (argc < 2) {
		print_help(&upatch_help);
		return EXIT_USAGE;
	}
	if (is_help(argv[1])) {
		print_help(&upatch_help);
		return 0;
	}
	if (is_list_cmds(argv[1])) {
		print_subcmd_list(upatch_subcmds, ARRAY_SIZE(upatch_subcmds));
		return 0;
	}
	sub = resolve_subcommand("backend upatch", argv[1], upatch_subcmds,
				 ARRAY_SIZE(upatch_subcmds));
	if (!sub)
		return EXIT_USAGE;
	argc -= 2;
	argv += 2;
	if (!strcmp(sub, "put"))
		return upatch_put(argc, argv);
	if (!strcmp(sub, "get"))
		return upatch_version("backend upatch get", &upatch_get_help,
				      "GET", argc, argv);
	if (!strcmp(sub, "delete"))
		return upatch_version("backend upatch delete",
				      &upatch_delete_help, "DELETE", argc,
				      argv);
	if (!strcmp(sub, "certificate"))
		return upatch_certificate(argc, argv);
	return call_list(&list, argc, argv);
}

/* ----- publication ----------------------------------------------- */

enum publication_put_opt {
	PUBLICATION_ACCEPT_FROM = CALL_OPTS_END,
	PUBLICATION_MERGE_FROM,
};

static const struct opt_spec publication_put_opts[] = {
	CALL_OPTS,
	[PUBLICATION_ACCEPT_FROM] = { "--accept-from", 0, OPT_REPEAT,
		"<tree-id>",
		"a tree whose nodes may leave it for this one; once for each" },
	[PUBLICATION_MERGE_FROM] = { "--merge-from", 0, OPT_REPEAT,
		"<tree-id>",
		"a tree of the tenant this one takes its operations from; once for each" },
};

static const struct opt_spec publication_add_opts[] = {
	CALL_OPTS,
	[UPATCH_VERSION] = { "--version", 0, 0, "<version>",
		"the version of the upatch to add; default the one put last" },
};

static const struct help_item publication_subcmds[] = {
	{ "put", "publish a tree, or run a merged tree's merge again" },
	{ "get", "print what the service published of a tree" },
	{ "delete", "forget a tree; what the registry holds stays" },
	{ "list", "print the trees the service publishes for the tenant" },
	{ "add", "add a upatch of the catalog to a tree" },
	{ "remove", "take a upatch out of a tree" },
};

static const struct help_section publication_sections[] = {
	HELP_ITEMS("subcommands:", publication_subcmds),
};

static const struct help_section publication_put_sections[] = {
	HELP_OPTIONS("options:", publication_put_opts),
};

static const struct help_section publication_add_sections[] = {
	HELP_OPTIONS("options:", publication_add_opts),
};

static const struct help publication_help = {
	.usage	    = "shirudo backend publication <put|get|delete|list|add|remove> "
		      "[options]",
	.summary    = "The trees the upatch service publishes for the tenant "
		      "of the token.\nThe service signs each generation with "
		      "its own key and stores where\nthe tree is with the "
		      "tree service.",
	.sections   = publication_sections,
	.n_sections = ARRAY_SIZE(publication_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend publication put qa-enforce " UPATCH_SERVICE "\n"
		      "  shirudo backend publication add qa-enforce xfs-fix \\\n"
		      "      " UPATCH_SERVICE "\n",
};

static const struct help publication_put_help = {
	.usage	    = "shirudo backend publication put <tree-id> "
		      "[--accept-from <tree-id>]...\n"
		      "                                [--merge-from <tree-id>]... "
		      "--service <url>\n"
		      "                                --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Publish the first generation of a tree: PUT "
		      "/v1/publications/<tree-id>.\nWith --merge-from the "
		      "tree is a merged tree, and the call copies into\nit "
		      "what its sources hold; a put of a merged tree the "
		      "service published\nruns the merge again. Prints the "
		      "publication.",
	.sections   = publication_put_sections,
	.n_sections = ARRAY_SIZE(publication_put_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend publication put qa-enforce --accept-from qa-observe \\\n"
		      "      " UPATCH_SERVICE "\n"
		      "  shirudo backend publication put fleet-all --merge-from fleet-a \\\n"
		      "      --merge-from fleet-b " UPATCH_SERVICE "\n",
};

static const struct help publication_get_help = {
	.usage	    = "shirudo backend publication get <tree-id> --service <url> "
		      "--token-file <path>\n"
		      "                                [--ca <path>]",
	.summary    = "Print what the service published of a tree and the "
		      "upatches it holds:\nGET /v1/publications/<tree-id>.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend publication get qa-enforce " UPATCH_SERVICE "\n",
};

static const struct help publication_delete_help = {
	.usage	    = "shirudo backend publication delete <tree-id> "
		      "--service <url>\n"
		      "                                   --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Remove the service's record of a tree and the "
		      "tenant's tree record:\nDELETE "
		      "/v1/publications/<tree-id>. What the registry holds "
		      "stays.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend publication delete qa-enforce \\\n"
		      "      " UPATCH_SERVICE "\n",
};

static const struct help publication_list_help = {
	.usage	    = "shirudo backend publication list --service <url> "
		      "--token-file <path>\n"
		      "                                 [--ca <path>] "
		      "[--after <name>] [--limit <n>]",
	.summary    = "Print the trees the service publishes for the tenant: "
		      "GET\n/v1/publications. An answer that does not hold "
		      "them all has a \"next\"\nmember, the name to pass to "
		      "--after for the rest.",
	.sections   = list_sections,
	.n_sections = ARRAY_SIZE(list_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend publication list " UPATCH_SERVICE "\n",
};

static const struct help publication_add_help = {
	.usage	    = "shirudo backend publication add <tree-id> <id> "
		      "[--version <version>]\n"
		      "                                --service <url> "
		      "--token-file <path> [--ca <path>]",
	.summary    = "Add a upatch of the catalog to a tree: PUT\n"
		      "/v1/publications/<tree-id>/upatches/<id>. The service "
		      "publishes the\ntree's next generation with one add "
		      "operation and prints the change.",
	.sections   = publication_add_sections,
	.n_sections = ARRAY_SIZE(publication_add_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend publication add qa-enforce xfs-fix --version 1.0.0 \\\n"
		      "      " UPATCH_SERVICE "\n",
};

static const struct help publication_remove_help = {
	.usage	    = "shirudo backend publication remove <tree-id> <id> "
		      "--service <url>\n"
		      "                                   --token-file <path> "
		      "[--ca <path>]",
	.summary    = "Take a upatch out of a tree: DELETE\n"
		      "/v1/publications/<tree-id>/upatches/<id>. The service "
		      "publishes the\ntree's next generation with one delete "
		      "operation and prints the change.",
	.sections   = named_sections,
	.n_sections = ARRAY_SIZE(named_sections),
	.footer	    = "Examples:\n"
		      "  shirudo backend publication remove qa-enforce xfs-fix \\\n"
		      "      " UPATCH_SERVICE "\n",
};

static int publication_body(const struct values *accepts,
			    const struct values *sources, char *body,
			    size_t size, size_t *len)
{
	struct json_emit e = { .buf = body, .cap = size };

	json_obj_open(&e);
	json_kv_string(&e, "schema", "shirudo.upatch.publication/1");
	values_emit(&e, "accepts", accepts);
	values_emit(&e, "merge_from", sources);
	json_obj_close(&e);
	*len = e.len;
	return e.err;
}

static int publication_put(int argc, const char **argv)
{
	struct call_request request = { .method = "PUT", .slow = true };
	struct values accepts = {}, sources = {};
	struct call_service service = {};
	char path[CALL_PATH_MAX];
	char body[CALL_BODY_MAX];
	const char *tree = NULL;
	struct opt_parser p;
	int opt;

	OPT_INIT(&p, "backend publication put", publication_put_opts,
		 &publication_put_help, argc, argv, 0);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		if (opt == OPT_DONE)
			return 0;
		if (opt == OPT_ARG && !tree) {
			tree = p.value;
			continue;
		}
		if (opt == OPT_ARG)
			opt_usage(&p, "takes one <tree-id>");
		if (opt < 0)
			return EXIT_USAGE;
		if (!call_option(&service, &p, opt) &&
		    !values_add(&p, opt == PUBLICATION_ACCEPT_FROM ?
				&accepts : &sources))
			return EXIT_USAGE;
	}
	if (!tree) {
		opt_usage(&p, "takes a <tree-id>");
		return EXIT_USAGE;
	}
	if (!call_path(&p, path, "/v1/publications", "<tree-id>", tree))
		return EXIT_USAGE;
	if (publication_body(&accepts, &sources, body, sizeof(body),
			     &request.len)) {
		opt_usage(&p, "the values do not fit a request of the service");
		return EXIT_USAGE;
	}
	request.path = path;
	request.body = body;
	return call_run(&p, &service, &request);
}

/* The body of an add: the schema and the version, when one is named. */
static int append_body(const char *version, char *body, size_t size,
		       size_t *len)
{
	struct json_emit e = { .buf = body, .cap = size };

	json_obj_open(&e);
	json_kv_string(&e, "schema", "shirudo.upatch.append/1");
	if (version)
		json_kv_string(&e, "version", version);
	json_obj_close(&e);
	*len = e.len;
	return e.err;
}

/* `publication add` and `remove`: a <tree-id>, an <id> and, to add, a version. */
static int publication_entry(bool add, int argc, const char **argv)
{
	struct call_request request = {
		.method = add ? "PUT" : "DELETE", .slow = true,
	};
	const char *tree = NULL, *id = NULL, *version = NULL;
	struct call_service service = {};
	char path[CALL_PATH_MAX];
	char body[CALL_BODY_MAX];
	struct opt_parser p;
	int opt, len;

	if (add)
		OPT_INIT(&p, "backend publication add", publication_add_opts,
			 &publication_add_help, argc, argv, 0);
	else
		OPT_INIT(&p, "backend publication remove", named_opts,
			 &publication_remove_help, argc, argv, 0);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		if (opt == OPT_DONE)
			return 0;
		if (opt == OPT_ARG && !id) {
			id = tree ? p.value : NULL;
			tree = tree ? tree : p.value;
			continue;
		}
		if (opt == OPT_ARG)
			opt_usage(&p, "takes one <tree-id> and one <id>");
		if (opt < 0)
			return EXIT_USAGE;
		if (!call_option(&service, &p, opt))
			version = p.value;
	}
	if (!id) {
		opt_usage(&p, "takes a <tree-id> and an <id>");
		return EXIT_USAGE;
	}
	if (!call_path(&p, path, "/v1/publications", "<tree-id>", tree))
		return EXIT_USAGE;
	len = (int)strlen(path);
	if (!call_name_valid(id) ||
	    strsprintf(path + len, sizeof(path) - (size_t)len, "/upatches/%s",
		       id) < 0) {
		opt_usage(&p, "'%s' is not an <id>", id);
		return EXIT_USAGE;
	}
	request.path = path;
	if (add && append_body(version, body, sizeof(body), &request.len)) {
		opt_usage(&p, "'%s' is not a <version>", version);
		return EXIT_USAGE;
	}
	if (add)
		request.body = body;
	return call_run(&p, &service, &request);
}

int backend_publication(int argc, const char **argv)
{
	struct call_words words = {
		.collection = "/v1/publications", .what = "<tree-id>",
	};
	const char *sub;

	if (argc < 2) {
		print_help(&publication_help);
		return EXIT_USAGE;
	}
	if (is_help(argv[1])) {
		print_help(&publication_help);
		return 0;
	}
	if (is_list_cmds(argv[1])) {
		print_subcmd_list(publication_subcmds,
				  ARRAY_SIZE(publication_subcmds));
		return 0;
	}
	sub = resolve_subcommand("backend publication", argv[1],
				 publication_subcmds,
				 ARRAY_SIZE(publication_subcmds));
	if (!sub)
		return EXIT_USAGE;
	argc -= 2;
	argv += 2;
	if (!strcmp(sub, "put"))
		return publication_put(argc, argv);
	if (!strcmp(sub, "add") || !strcmp(sub, "remove"))
		return publication_entry(!strcmp(sub, "add"), argc, argv);
	if (!strcmp(sub, "list")) {
		words.command = "backend publication list";
		words.help = &publication_list_help;
		return call_list(&words, argc, argv);
	}
	words.slow = !strcmp(sub, "delete");
	words.method = words.slow ? "DELETE" : "GET";
	words.command = words.slow ? "backend publication delete" :
			"backend publication get";
	words.help = words.slow ? &publication_delete_help :
		     &publication_get_help;
	return call_named(&words, argc, argv);
}

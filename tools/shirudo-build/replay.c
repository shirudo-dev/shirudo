// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * `shirudo-build upatch replay`: the plan the attach script of a .upatch
 * file returns over the recording of what a run read of a node. It runs
 * here, in the operator's helper, as nothing has verified the file: a
 * target runs a script only from bytes the kernel verified.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "package.h"
#include "util/attach.h"
#include "util/attach_recording.h"
#include "util/format.h"
#include "util/help.h"
#include "util/hex.h"
#include "util/io.h"
#include "util/json.h"
#include "util/log.h"
#include "util/malloc.h"
#include "util/options.h"
#include "util/upatch.h"

enum replay_opt {
	REPLAY_JSON,
};

static const struct opt_spec replay_opts[] = {
	[REPLAY_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
};

static const struct help_section replay_sections[] = {
	HELP_OPTIONS("options:", replay_opts),
};

static const struct help replay_help = {
	.usage	    = "shirudo upatch replay <file> <recording> [--json]",
	.summary    = "Run the attach script of a .upatch file over a recording that\n"
		      "`shirudo upatch plan --record` wrote on a node, and print the plan\n"
		      "the script returns for that node. The script asks no kernel and\n"
		      "opens no file: each dump and each build ID is answered from the\n"
		      "recording, and one the recording does not hold fails the script.\n"
		      "The file needs no signature that a target trusts, and the command\n"
		      "loads nothing. Runs on the operator host.",
	.sections   = replay_sections,
	.n_sections = ARRAY_SIZE(replay_sections),
	.footer	    =
"Examples:\n"
"  shirudo upatch replay app-sandbox.upatch app-sandbox.rec\n"
"  shirudo upatch replay app-sandbox.upatch app-sandbox.rec --json",
};

/* A .upatch with an attach script, and what the script and its plan point into. */
struct replayed {
	const char			*path;
	struct upatch			u;
	struct prog_spec		*specs;
	struct attach_upatch_script	script;
	__u8				*recorded;
	size_t				recorded_len;
	struct attach_plan		plan;
};

static void replayed_free(struct replayed *r)
{
	attach_plan_free(&r->plan);
	xfree(r->recorded, r->recorded ? r->recorded_len + 1 : 0);
	attach_script_close(&r->script);
	prog_specs_free(r->specs, r->u.hdr.nr_progs);
	upatch_close(&r->u);
}

static int open_script(struct replayed *r)
{
	const void *attach;
	__u32 len;
	int ret;

	ret = upatch_open(r->path, &r->u);
	if (ret) {
		pr_err("upatch replay: %s: %s", r->path, strerror(-ret));
		return ret;
	}
	if (!upatch_has_attach_script(&r->u)) {
		pr_err("upatch replay: %s has no attach script", r->path);
		return -ENODATA;
	}
	attach = upatch_signed_attach(&r->u, &len);
	ret = attach ? prog_specs_parse(attach, len, r->u.hdr.nr_maps,
					r->u.hdr.nr_progs, &r->specs) : -EINVAL;
	if (!ret)
		ret = attach_script_open(&r->u, r->specs, r->u.hdr.nr_progs,
					 &r->script);
	if (ret)
		pr_err("upatch replay: %s: the attach script does not fit the program table: %s",
		       r->path, strerror(-ret));
	return ret;
}

static int replay(struct replayed *r, const char *recording_path)
{
	struct attach_recording recording;
	int ret;

	ret = read_file(recording_path, ATTACH_RECORDING_BYTES_MAX,
			&r->recorded, &r->recorded_len);
	if (ret) {
		pr_err("upatch replay: %s: %s", recording_path, strerror(-ret));
		return ret;
	}
	ret = attach_recording_parse(r->recorded, r->recorded_len, &recording);
	if (ret) {
		pr_err("upatch replay: %s is no attach recording", recording_path);
		return ret;
	}
	ret = attach_script_replay(&r->script.script, &r->u, ATTACH_REASON_EVENT,
				   &recording, &r->plan);
	if (ret)
		pr_err("upatch replay: the attach script of %s gave no plan: %s",
		       r->path, ret == -EINVAL ? "it failed" : strerror(-ret));
	return ret;
}

static void payload_hex(const struct upatch *u,
			char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1])
{
	hex_encode(u->hdr.payload_sha256, UPATCH_PAYLOAD_HASH_LEN, hex);
}

static void print_text(const struct replayed *r, const char *recording_path)
{
	char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	char name[UPATCH_NAME_MAX + 1];

	upatch_header_name(&r->u, name);
	payload_hex(&r->u, hex);
	printf("%-22s ", "Path:");
	fputs_sanitized(r->path, stdout);
	printf("\n%-22s ", "Name:");
	fputs_sanitized(name, stdout);
	printf("\n%-22s %s\n", "Payload sha256:", hex);
	printf("%-22s ", "Recording:");
	fputs_sanitized(recording_path, stdout);
	putchar('\n');
	attach_plan_print(stdout, &r->script.script, &r->plan);
}

static int print_json(const struct replayed *r, const char *recording_path)
{
	struct json_emit e = { .max = JSON_MAX_BYTES };
	char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	char name[UPATCH_NAME_MAX + 1];
	int ret;

	upatch_header_name(&r->u, name);
	payload_hex(&r->u, hex);
	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_string_lossy(&e, "path", r->path);
	json_kv_string_lossy(&e, "name", name);
	json_kv_string(&e, "payload_sha256", hex);
	json_kv_string_lossy(&e, "recording", recording_path);
	attach_plan_emit(&e, &r->script.script, &r->plan);
	json_obj_close(&e);
	ret = e.err;
	if (ret)
		pr_err("upatch replay: cannot encode the JSON: %s",
		       strerror(-ret));
	else
		puts(e.buf);
	xfree(e.buf, e.cap);
	return ret;
}

int build_upatch_replay(int argc, const char **argv)
{
	const char *recording_path = NULL;
	struct replayed r = {};
	struct opt_parser p;
	bool json = false;
	int ret, opt;

	OPT_INIT(&p, "upatch replay", replay_opts, &replay_help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case REPLAY_JSON:
			json = true;
			break;
		case OPT_ARG:
			if (recording_path) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			if (r.path)
				recording_path = p.value;
			else
				r.path = p.value;
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (!recording_path) {
		opt_usage(&p, "takes <file> and <recording>");
		return EXIT_USAGE;
	}

	ret = open_script(&r);
	if (!ret)
		ret = replay(&r, recording_path);
	if (!ret && json)
		ret = print_json(&r, recording_path);
	else if (!ret)
		print_text(&r, recording_path);
	replayed_free(&r);
	return ret ? 1 : 0;
}

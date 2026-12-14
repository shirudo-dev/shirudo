// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * shirudo upatch {info,load,unload,list} -- subcommand router.
 */

#include <endian.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <linux/if_link.h>
#include <linux/keyctl.h>

#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>

#include <shirudo/enforcement.h>
#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "builtin.h"
#include "util/attach.h"
#include "util/attach_recording.h"
#include "util/chain.h"
#include "util/config.h"
#include "util/crypto.h"
#include "util/eventlog.h"
#include "util/elf_target.h"
#include "util/format.h"
#include "util/help.h"
#include "util/io.h"
#include "util/java_agent.h"
#include "util/json.h"
#include "util/kernel_abi.h"
#include "util/identity.h"
#include "util/keyring.h"
#include "util/tpm.h"
#include "util/log.h"
#include "util/measured.h"
#include "util/options.h"
#include "util/hex.h"
#include "util/malloc.h"
#include "util/paths.h"
#include "util/report.h"
#include "util/seal.h"
#include "util/timefmt.h"
#include "util/upatch.h"
#include "util/upatch_decode.h"
#include "util/upatch_files.h"
#include "util/upatch_maps.h"
#include "util/upatch_maps_otel.h"
#include "util/tcx.h"
#include "util/upatch_pins.h"
#include "util/upatch_probes.h"
#include "util/upatch_resolve.h"
#include "util/upatch_verify.h"
#include "util/upatch_table.h"
#include "util/upatch_usdt.h"
#include "util/version.h"
#include "util/xdp.h"

#ifndef NFPROTO_IPV6
#define NFPROTO_IPV6			10
#endif
#ifndef NF_INET_PRE_ROUTING
#define NF_INET_PRE_ROUTING		0
#endif
#ifndef NF_IP6_PRI_RAW_BEFORE_DEFRAG
#define NF_IP6_PRI_RAW_BEFORE_DEFRAG	(-450)
#endif

static void rep_fail(struct op_report *rep, const char *phase,
		     const char *cat, int err, const char *msg)
{
	if (!rep)
		return;
	rep->ok = false;
	rep->phase = phase;
	rep->category = cat;
	rep->err = err < 0 ? -err : err;
	if (msg && strscpy(rep->message, msg, sizeof(rep->message)) < 0)
		memcpy(rep->message + sizeof(rep->message) - 4, "...", 4);
}

/*
 * ENOPKG is the kernel's X.509 parser meeting an algorithm it was not
 * built with: an ML-DSA signature without CONFIG_CRYPTO_MLDSA.
 */
static const char *cat_from_load_errno(int e)
{
	switch (e) {
	case EKEYREJECTED:
		return "signature_rejected";
	case ENOKEY:
		return "keyring_missing";
	case ENOPKG:
		return "signature_unsupported";
	case EACCES:
	case EPERM:
		return "lsm_denied";
	default:
		return "verifier_rejected";
	}
}

/* Only a pin that is gone or holds another object says what the pin is. */
static const char *cat_from_pin_errno(int e)
{
	switch (e) {
	case EACCES:
	case EPERM:
		return "lsm_denied";
	case ENOENT:
	case ESTALE:
		return "tampered";
	default:
		return "unknown";
	}
}

static const char *cat_from_target_errno(int e)
{
	switch (e) {
	case ENOENT:
	case ENOTDIR:
		return "attach_target_missing";
	case ESTALE:
		return "binary_mismatch";
	case EMEDIUMTYPE:
		return "attach_target_overlay";
	case EACCES:
	case EPERM:
		return "lsm_denied";
	case ERANGE:
	case EINVAL:
	case E2BIG:
		return "parser_rejected";
	default:
		return "unknown";
	}
}

/*
 * attach_and_pin_progs() fails with a negative errno, or with a positive
 * enum xdp_attach_err or tcx_attach_err for a device and an enum
 * probe_attach_err for a file.
 */
static const char *cat_from_attach_err(int err)
{
	switch (err) {
	case TCX_ERR_CHAIN_FULL:
		return "tcx_chain_full";
	case XDP_ERR_NO_NATIVE:
		return "xdp_native_unsupported";
	case XDP_ERR_NO_MULTIBUF:
		return "xdp_multibuf_unsupported";
	case XDP_ERR_DRIVER_SETTINGS:
		return "xdp_driver_refused";
	case XDP_ERR_OCCUPIED:
		return "xdp_device_occupied";
	case PROBE_ERR_SITE:
		return "uprobe_site_mismatch";
	case PROBE_ERR_REFUSED:
		return "uprobe_refused";
	case PROBE_ERR_OVERLAY:
		return "attach_target_overlay";
	case XDP_ERR_LINK_SCOPE:
	case TCX_ERR_LINK_SCOPE:
	case -EXDEV:
		return "attach_scope_mismatch";
	case -ENOENT:
	case -ENOTDIR:
	case -ESRCH:
		return "attach_target_missing";
	case -ESTALE:
		return "binary_mismatch";
	case -EOPNOTSUPP:
		return "kernel_abi_unsupported";
	case -EACCES:
	case -EPERM:
		return "lsm_denied";
	default:
		return "unknown";
	}
}

static const char *decoder_language_str(__u32 language)
{
	return language == UPATCH_DECODER_LANG_LUA ? "lua" : "unknown";
}

static const char *attach_language_str(__u32 language)
{
	return language == UPATCH_ATTACH_LANG_LUA ? "lua" : "unknown";
}

static const char *decoder_input_str(__u32 input_format)
{
	return input_format == UPATCH_DECODER_INPUT_MAP_V1 ?
		"shirudo.map.v1" : "unknown";
}

static const char *decoder_signal_str(__u32 signal)
{
	return signal == UPATCH_DECODER_EXPORT_LOG ? "log" :
		signal == UPATCH_DECODER_EXPORT_METRIC ? "metric" :
		"unknown";
}

static int print_sha256_hex(const __u8 hash[32])
{
	char hex[65];

	hex_encode(hash, 32, hex);
	return fputs(hex, stdout) < 0 ? -1 : 0;
}

enum upatch_info_opt {
	UPATCH_INFO_JSON,
};

static const struct opt_spec upatch_info_opts[] = {
	[UPATCH_INFO_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
};

static const struct help_section upatch_info_sections[] = {
	HELP_OPTIONS("options:", upatch_info_opts),
};

enum upatch_list_opt {
	UPATCH_LIST_JSON,
};

static const struct opt_spec upatch_list_opts[] = {
	[UPATCH_LIST_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
};

static const struct help_section upatch_list_sections[] = {
	HELP_OPTIONS("options:", upatch_list_opts),
};

enum upatch_op_opt {
	UPATCH_OP_EXPECT_CHAIN,
	UPATCH_OP_EXPECT_VERSION_ID,
	UPATCH_OP_REPORT,
};

static const struct opt_spec upatch_op_opts[] = {
	[UPATCH_OP_EXPECT_CHAIN] = { "--expect-chain", 0, 0, "<register>",
		"refuse unless the register holds this" },
	[UPATCH_OP_EXPECT_VERSION_ID] = { "--expect-version-id", 0, 0,
		"<version-id>", "refuse unless SHIRUDO_VERSION_ID is this" },
	[UPATCH_OP_REPORT] = { "--report", 0, 0, "<path>",
		"write the JSON report; - for standard output" },
};

static const struct help_section upatch_op_sections[] = {
	HELP_OPTIONS("options:", upatch_op_opts),
};

static const struct help upatch_info_help = {
	.usage   = "shirudo upatch info [--json] <file>",
	.summary = "Describe a .upatch file: its header, signature, payload "
		   "digest, attach\nmetadata and signed decoders. Reads only "
		   "the file, on any host;\n`shirudo upatch get` describes a "
		   "upatch as the target kernel has it.",
	.footer  =
"Examples:\n"
"  shirudo upatch info cve-2026-31431-af-alg-block.upatch\n"
"  shirudo upatch info --json /var/lib/shirudo/upatches/kernel-obs.upatch",
	.sections   = upatch_info_sections,
	.n_sections = ARRAY_SIZE(upatch_info_sections),
};

static const struct help upatch_list_help = {
	.usage   = "shirudo upatch list [--json]",
	.summary = "List the upatches archived under /var/lib/shirudo/upatches, "
		   "which init\nrestores at boot, with whether each is loaded "
		   "now, and any upatch\nloaded without an archive (target).",
	.footer  =
"Examples:\n"
"  shirudo upatch list\n"
"  shirudo upatch list --json",
	.sections   = upatch_list_sections,
	.n_sections = ARRAY_SIZE(upatch_list_sections),
};

static const struct help upatch_load_help = {
	.usage   = "shirudo upatch load [--expect-chain <register>]\n"
		   "                           [--expect-version-id <version-id>]\n"
		   "                           [--report <path>] <file>",
	.summary = "Load a signed .upatch into the kernel: verify its "
		   "signature, run its\nloader, pin what it attached and "
		   "extend this boot's TPM measurement\nregister (target).",
	.footer  =
"Examples:\n"
"  shirudo upatch load cve-2026-31431-af-alg-block.upatch\n"
"  shirudo upatch load --expect-chain \\\n"
"    c50b22ac27c5bb6a90ee5ff9b440fbbd5bb60b84a2aa7b395daec3f330886fcd \\\n"
"    cve-2026-31431-af-alg-block.upatch\n"
"  shirudo upatch load --report - cve-2026-31431-af-alg-block.upatch",
	.sections   = upatch_op_sections,
	.n_sections = ARRAY_SIZE(upatch_op_sections),
};

static const struct help upatch_unload_help = {
	.usage   = "shirudo upatch unload [--expect-chain <register>]\n"
		   "                             [--expect-version-id <version-id>]\n"
		   "                             [--report <path>] <directive>",
	.summary = "Apply a signed unload directive: detach the upatch it "
		   "names, remove its\npins and archive, and extend this "
		   "boot's TPM measurement register, which\nan unload moves "
		   "forward like a load (target).",
	.footer  =
"Examples:\n"
"  shirudo upatch unload cve-2026-31431-af-alg-block.unload.upatch\n"
"  shirudo upatch unload --report - \\\n"
"    cve-2026-31431-af-alg-block.unload.upatch",
	.sections   = upatch_op_sections,
	.n_sections = ARRAY_SIZE(upatch_op_sections),
};

enum upatch_map_opt {
	UPATCH_MAP_ALL,
	UPATCH_MAP_JSON,
	UPATCH_MAP_SHOW_FULL,
	UPATCH_MAP_PEEK,
	UPATCH_MAP_RAW,
	UPATCH_MAP_OTEL,
};

static const struct opt_spec upatch_map_opts[] = {
	[UPATCH_MAP_ALL] = { "--all", 0, 0, NULL,
		"show or export every map of every loaded upatch" },
	[UPATCH_MAP_JSON] = { "--json", 0, OPT_OPTIONAL, "<path>",
		"print one JSON document per map, or append to <path>" },
	[UPATCH_MAP_SHOW_FULL] = { "--show-full", 0, 0, NULL,
		"show every entry of a map, not the first 256" },
	[UPATCH_MAP_PEEK] = { "--peek", 0, 0, NULL,
		"export serializer-backed maps without draining them" },
	[UPATCH_MAP_RAW] = { "--raw", 0, 0, NULL,
		"show the map as read, not what its decoder returns" },
	[UPATCH_MAP_OTEL] = { "--otel", 0, 0, NULL,
		"send the maps to the OTLP collector map_export names" },
};

static const struct help_section upatch_map_sections[] = {
	HELP_OPTIONS("options:", upatch_map_opts),
};

static const struct help upatch_map_help = {
	.usage      = "shirudo upatch map [--all] [--json[=<path>]] "
		      "[--show-full] [--peek]\n"
		      "                          [--raw] [--otel] "
		      "[<upatch> [<map>]]",
	.summary    = "Read the pinned maps of loaded upatches. With no "
		      "arguments, list every\npinned map; with <upatch>, the "
		      "maps of that upatch. With <upatch> <map>,\nshow what "
		      "the map's signed decoder returns, or the map as read "
		      "when it\nhas none: its entries typed from BTF where the "
		      "build kept it, or the\npages its serializer returns. "
		      "With --all, show or export every loaded\nmap as the "
		      "command line and the map_export settings say, and with "
		      "--otel\nsend the log record the attach script of a "
		      "upatch exports about its\nlinks (target).",
	.sections   = upatch_map_sections,
	.n_sections = ARRAY_SIZE(upatch_map_sections),
	.footer     =
"Examples:\n"
"  shirudo upatch map\n"
"  shirudo upatch map kernel-obs\n"
"  shirudo upatch map kernel-obs exec\n"
"  shirudo upatch map kernel-obs exec --json\n"
"  shirudo upatch map cve-2026-63984-rpl-detector hits --raw --show-full\n"
"  shirudo upatch map kernel-obs exec --json=/var/log/shirudo/maps.ndjson\n"
"  shirudo upatch map kernel-obs exec --otel\n"
"  shirudo upatch map --all",
};

enum upatch_get_opt {
	UPATCH_GET_JSON,
	UPATCH_GET_SHOW_FULL,
	UPATCH_GET_SOURCE,
};

static const struct opt_spec upatch_get_opts[] = {
	[UPATCH_GET_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
	[UPATCH_GET_SHOW_FULL] = { "--show-full", 0, 0, NULL,
		"read every entry of a map, not the first 256" },
	[UPATCH_GET_SOURCE] = { "--source", 0, 0, NULL,
		"print the source lines the kernel holds" },
};

static const struct help_section upatch_get_sections[] = {
	HELP_OPTIONS("options:", upatch_get_opts),
};

static const struct help upatch_get_help = {
	.usage   = "shirudo upatch get <name> [--json] [--show-full] [--source]",
	.summary = "Describe a loaded upatch as the kernel has it: when it "
		   "was loaded, its\npayload, its programs with where they "
		   "attach and the runs the kernel\nskipped, its links on "
		   "devices and into files beside the plan of its\nattach "
		   "script, and its maps with their entries. --source adds "
		   "the source\nlines its BTF line_info keeps, which --json "
		   "always has. Reads only, and\ndrains no serializer "
		   "(target).",
	.sections   = upatch_get_sections,
	.n_sections = ARRAY_SIZE(upatch_get_sections),
	.footer  =
"Examples:\n"
"  shirudo upatch get kernel-obs\n"
"  shirudo upatch get cve-2026-63984-rpl-detector --source\n"
"  shirudo upatch get cve-2026-63984-rpl-detector --json",
};

/*
 * upatch info checks no signature, so the names it prints are as the
 * file has them.
 */
static char *printable(char *s)
{
	text_sanitize(s, strlen(s), false);
	return s;
}

static void print_decoders(const struct upatch *u)
{
	struct upatch_decoder_view d;
	__u32 j, n = 0;

	for (j = 0; j < u->nr_decoders; j++)
		n += !upatch_decoder_view(u, j, &d);
	printf("\nDecoders (%u):\n", n);
	if (!n)
		printf("  none\n");
	for (j = 0, n = 0; j < u->nr_decoders; j++) {
		if (upatch_decoder_view(u, j, &d))
			continue;
		if (n++)
			printf("\n");
		printf("  %-22s %s\n", "upatch:",
		       d.upatch[0] ? printable(d.upatch) : "none");
		printf("  %-22s %s\n", "Map:", printable(d.map));
		printf("  %-22s %s\n", "Language:",
		       decoder_language_str(d.language));
		printf("  %-22s %u\n", "API version:", d.api_version);
		printf("  %-22s %s\n", "Input format:",
		       decoder_input_str(d.input_format));
		printf("  %-22s %s\n", "Export signal:",
		       decoder_signal_str(d.export_signal));
		printf("  %-22s %s\n", "Source file:", printable(d.source_name));
		printf("  %-22s %s\n", "Entrypoint:", printable(d.entrypoint));
		printf("  %-22s %u bytes\n", "Source length:", d.source_len);
	}
}

/* The upatches a tcx program runs before, or the ones it runs after. */
static void attach_order_json(struct json_emit *e, const struct upatch *u,
			      __u32 program, bool before)
{
	struct upatch_attach_order_view order;
	__u32 i;

	json_arr_open(e, before ? "runs_before" : "runs_after");
	for (i = 0; !upatch_attach_order_view(u, i, &order); i++) {
		if (order.program == program && order.before == before)
			json_str_lossy(e, order.upatch, strlen(order.upatch));
	}
	json_arr_close(e);
}

static void attach_script_json(struct json_emit *e, const struct upatch *u)
{
	struct upatch_attach_script_view script;
	struct upatch_attach_program_view prog;
	struct upatch_attach_source_view src;
	__u32 i;

	if (upatch_attach_script_view(u, &script)) {
		json_kv_null(e, "attach_script");
		return;
	}
	json_obj_open_key(e, "attach_script");
	json_kv_string(e, "language", attach_language_str(script.language));
	json_kv_int(e, "api_version", script.api_version);
	json_kv_string_lossy(e, "entrypoint", script.entrypoint);
	if (script.export[0])
		json_kv_string_lossy(e, "export", script.export);
	else
		json_kv_null(e, "export");
	json_arr_open(e, "sources");
	for (i = 0; !upatch_attach_source_view(u, i, &src); i++) {
		json_obj_open(e);
		json_kv_string_lossy(e, "source_file", src.name);
		json_kv_int(e, "source_len", src.source_len);
		json_obj_close(e);
	}
	json_arr_close(e);
	json_arr_open(e, "programs");
	for (i = 0; !upatch_attach_program_view(u, i, &prog); i++) {
		json_obj_open(e);
		json_kv_string_lossy(e, "name", prog.name);
		json_key(e, "section");
		json_str_lossy(e, prog.section, prog.section_len);
		attach_order_json(e, u, i, true);
		attach_order_json(e, u, i, false);
		json_obj_close(e);
	}
	json_arr_close(e);
	json_obj_close(e);
}

static void print_attach_sources(const struct upatch *u, __u32 nr_sources)
{
	struct upatch_attach_source_view src;
	__u32 i;

	printf("\nAttach sources (%u):\n", nr_sources);
	if (!nr_sources)
		printf("  none\n");
	for (i = 0; !upatch_attach_source_view(u, i, &src); i++) {
		if (i)
			printf("\n");
		printf("  %-22s %s\n", "Source file:", printable(src.name));
		printf("  %-22s %u bytes\n", "Source length:", src.source_len);
	}
}

static void print_attach_program(struct upatch_attach_program_view *prog)
{
	size_t size = (size_t)prog->section_len + 1;
	char *section = xmalloc(size);

	if (section && span_to_str(section, size, prog->section, prog->section_len))
		section[0] = '\0';
	printf("  %-22s %s\n", "Name:", printable(prog->name));
	printf("  %-22s %s\n", "Section:",
	       section && section[0] ? printable(section) : "?");
	xfree(section, size);
}

static void print_attach_order(const struct upatch *u, __u32 program, bool before)
{
	struct upatch_attach_order_view order;
	char name[UPATCH_NAME_MAX];
	__u32 i;

	for (i = 0; !upatch_attach_order_view(u, i, &order); i++) {
		if (order.program != program || order.before != before)
			continue;
		if (strscpy(name, order.upatch, sizeof(name)) < 0)
			strscpy_literal(name, "?");
		printf("  %-22s %s\n", before ? "Runs before:" : "Runs after:",
		       printable(name));
	}
}

static void print_attach_programs(const struct upatch *u, __u32 nr_programs)
{
	struct upatch_attach_program_view prog;
	__u32 i;

	printf("\nAttach programs (%u):\n", nr_programs);
	if (!nr_programs)
		printf("  none\n");
	for (i = 0; !upatch_attach_program_view(u, i, &prog); i++) {
		if (i)
			printf("\n");
		print_attach_program(&prog);
		print_attach_order(u, i, true);
		print_attach_order(u, i, false);
	}
}

static void print_attach_script(const struct upatch *u)
{
	struct upatch_attach_script_view script;

	printf("\nAttach script:\n");
	if (upatch_attach_script_view(u, &script)) {
		printf("  none\n");
		return;
	}
	printf("  %-22s %s\n", "Language:", attach_language_str(script.language));
	printf("  %-22s %u\n", "API version:", script.api_version);
	printf("  %-22s %s\n", "Entrypoint:", printable(script.entrypoint));
	printf("  %-22s %s\n", "Export:", script.export[0] ? printable(script.export) : "none");
	print_attach_sources(u, script.nr_sources);
	print_attach_programs(u, script.nr_programs);
}

static int cmd_upatch_info(int argc, const char **argv)
{
	char name[UPATCH_NAME_MAX + 1];	/* not NUL-term on disk */
	const __u8 *unload_payload;
	char file[PATH_MAX];
	struct upatch u;
	const char *path = NULL;
	struct opt_parser p;
	int opt, err, ret = 1;
	bool json = false;
	__u32 attach_len, jar_len;

	OPT_INIT(&p, "upatch info", upatch_info_opts, &upatch_info_help, argc,
		 argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case UPATCH_INFO_JSON:
			json = true;
			break;
		case OPT_ARG:
			if (path) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			path = p.value;
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (!path) {
		opt_usage(&p, "takes <file>");
		return EXIT_USAGE;
	}

	err = upatch_open(path, &u);
	if (err == -ENOEXEC) {
		pr_err("upatch info: %s is an unsigned BPF object from `shirudo build --bpf`; upatch info reads only signed upatches",
		       path);
		return 1;
	}
	if (err != 0) {
		pr_err("upatch info: %s: %s", path, strerror(-err));
		return 1;
	}

	upatch_header_name(&u, name);
	upatch_signed_attach(&u, &attach_len);
	upatch_signed_jar(&u, &jar_len);
	unload_payload = upatch_signed_unload_payload(&u);

	if (json) {
		struct json_emit e = { .max = JSON_MAX_BYTES };
		char payload_hex[2 * 32 + 1];

		hex_encode(u.hdr.payload_sha256, 32, payload_hex);
		json_obj_open(&e);
		json_kv_int(&e, "schema", 1);
		json_kv_string_lossy(&e, "path", path);
		json_kv_string_lossy(&e, "name", name);
		json_kv_string(&e, "type",
			       upatch_is_unload(&u) ? "unload" : "load");
		json_kv_string(&e, "payload_type",
			       upatch_type_str(&u));
		json_kv_int(&e, "format_version", u.hdr.version);
		json_kv_string(&e, "payload_sha256", payload_hex);
		json_kv_int(&e, "file_size", (__s64)u.map_size);
		json_kv_int(&e, "loader_insns_off", u.hdr.loader_insns_off);
		json_kv_int(&e, "loader_insns_len",
			    u.hdr.loader_insns_len);
		json_kv_int(&e, "log_buffer_size", u.hdr.log_buf_sz);
		json_kv_int(&e, "data_off", u.hdr.data_off);
		json_kv_int(&e, "data_len", u.hdr.data_len);
		json_kv_int(&e, "signature_off", u.hdr.signature_off);
		json_kv_int(&e, "signature_len", u.hdr.signature_len);
		if (upatch_signed_name(&u)) {
			memcpy(name, upatch_signed_name(&u), sizeof(u.hdr.name));
			json_kv_string_lossy(&e, "signed_name", name);
		} else {
			json_kv_null(&e, "signed_name");
		}
		json_kv_int(&e, "attach_metadata_len", attach_len);
		json_kv_int(&e, "jar_len", jar_len);
		if (unload_payload) {
			hex_encode(unload_payload, 32, payload_hex);
			json_kv_string(&e, "unload_payload_sha256", payload_hex);
		} else {
			json_kv_null(&e, "unload_payload_sha256");
		}
		json_arr_open(&e, "decoders");
		for (__u32 j = 0; j < u.nr_decoders; j++) {
			struct upatch_decoder_view d;

			if (upatch_decoder_view(&u, j, &d))
				continue;
			json_obj_open(&e);
			json_kv_string(&e, "language",
				       decoder_language_str(d.language));
			json_kv_int(&e, "api_version", d.api_version);
			json_kv_string(&e, "input_format",
				       decoder_input_str(d.input_format));
			json_kv_string(&e, "export_signal",
				       decoder_signal_str(d.export_signal));
			if (d.upatch[0])
				json_kv_string_lossy(&e, "upatch", d.upatch);
			else
				json_kv_null(&e, "upatch");
			json_kv_string_lossy(&e, "map", d.map);
			json_kv_string_lossy(&e, "source_file", d.source_name);
			json_kv_string_lossy(&e, "entrypoint", d.entrypoint);
			json_kv_int(&e, "source_len", d.source_len);
			json_obj_close(&e);
		}
		json_arr_close(&e);
		attach_script_json(&e, &u);
		json_obj_close(&e);
		if (e.err)
			pr_err("upatch info: cannot encode the JSON: %s",
			       strerror(-e.err));
		else
			printf("%s\n", e.buf);
		xfree(e.buf, e.cap);
		ret = e.err ? 1 : 0;
		goto out;
	}

	if (strscpy(file, path, sizeof(file)) < 0)
		strscpy_literal(file, "?");
	printf("%-22s %s\n", "Path:", printable(file));
	printf("%-22s %s\n", "Name:", printable(name));
	printf("%-22s %s\n", "Type:", upatch_is_unload(&u) ? "unload" : "load");
	printf("%-22s %s\n", "Payload type:", upatch_type_str(&u));
	printf("%-22s %u\n", "Format version:", u.hdr.version);
	printf("%-22s ", "Payload sha256:");
	print_sha256_hex(u.hdr.payload_sha256);
	printf("\n");
	printf("%-22s %zu bytes\n", "File size:", u.map_size);

	/* A Java upatch runs no loader; its jar is a signed section. */
	if (u.hdr.type != UPATCH_TYPE_JAVA) {
		printf("\nLoader:\n");
		printf("  %-22s %u\n", "Instructions offset:",
		       u.hdr.loader_insns_off);
		printf("  %-22s %u bytes\n", "Instructions length:",
		       u.hdr.loader_insns_len);
		printf("  %-22s %u bytes\n", "Log buffer size:",
		       u.hdr.log_buf_sz);
		printf("  %-22s %u\n", "Data offset:", u.hdr.data_off);
		printf("  %-22s %u bytes\n", "Data length:", u.hdr.data_len);
	}

	printf("\nSignature:\n");
	printf("  %-22s %u\n", "Offset:", u.hdr.signature_off);
	printf("  %-22s %u bytes\n", "Length:", u.hdr.signature_len);

	printf("\nSigned sections:\n");
	if (upatch_signed_name(&u)) {
		memcpy(name, upatch_signed_name(&u), sizeof(u.hdr.name));
		printf("  %-22s %s\n", "Name:", printable(name));
	} else {
		printf("  %-22s none\n", "Name:");
	}
	if (attach_len)
		printf("  %-22s %u bytes\n", "Attach metadata:", attach_len);
	else
		printf("  %-22s none\n", "Attach metadata:");
	if (jar_len)
		printf("  %-22s %u bytes\n", "Java agent jar:", jar_len);
	else
		printf("  %-22s none\n", "Java agent jar:");
	if (unload_payload) {
		printf("  %-22s ", "Unload payload:");
		print_sha256_hex(unload_payload);
		printf("\n");
	} else {
		printf("  %-22s none\n", "Unload payload:");
	}

	print_decoders(&u);
	print_attach_script(&u);
	ret = 0;
out:
	upatch_close(&u);
	return ret;
}

static int is_not_dot(const struct dirent *e)
{
	return strcmp(e->d_name, ".") && strcmp(e->d_name, "..");
}

/* One upatch of the list; NULL or -1 where it cannot be read. */
struct list_row {
	char		name[UPATCH_NAME_MAX + 1];
	int		loaded;		/* 1, 0, or -errno */
	bool		archived;
	const char	*type;
	const char	*kind;
	char		payload[2 * 32 + 1];	/* "" when unknown */
	int		err;		/* of reading the archive */
};

static void list_row_loaded(struct list_row *row, bool java)
{
	row->loaded = java ? java_agent_loaded(row->name) :
			     upatch_pinned(row->name);
	if (row->loaded < 0)
		pr_err("upatch list: cannot read the pins of %s: %s",
		       row->name, strerror(-row->loaded));
}

static int list_archived(const char *file, struct list_row *row)
{
	char path[PATH_MAX];
	struct upatch u;
	size_t len;
	int ret;

	if (strsprintf(path, sizeof(path), "%s/%s", UPATCHES_DIR, file) < 0)
		return -ENAMETOOLONG;
	row->archived = true;
	ret = upatch_open(path, &u);
	if (ret) {
		/* The file is named after its upatch: <name>.upatch. */
		len = strlen(file) - strlen(".upatch");
		if (strscpy(row->name, file, min(len + 1, sizeof(row->name))) < 0)
			strscpy_literal(row->name, "?");
		row->err = ret;
		pr_err("upatch list: cannot read %s: %s", path, strerror(-ret));
		if (upatch_name_valid(row->name))
			list_row_loaded(row, false);
		else
			row->loaded = -EINVAL;
		return 0;
	}
	upatch_header_name(&u, row->name);
	hex_encode(u.hdr.payload_sha256, 32, row->payload);
	row->type = upatch_is_unload(&u) ? "unload" : "load";
	row->kind = upatch_type_str(&u);
	list_row_loaded(row, u.hdr.type == UPATCH_TYPE_JAVA);
	upatch_close(&u);
	return 0;
}

/* A pinned upatch is a BPF load; its digest is on the pin. */
static void list_pinned(const char *name, struct list_row *row)
{
	if (strscpy(row->name, name, sizeof(row->name)) < 0)
		strscpy_literal(row->name, "?");
	row->loaded = 1;
	row->type = "load";
	row->kind = "bpf";
	upatch_payload_sha256(name, row->payload, sizeof(row->payload));
}

static void list_rows_print(const struct list_row *rows, size_t n_rows)
{
	size_t width = NAME_COLUMN_MIN;
	char payload[19];
	size_t i;

	printf("upatches (%zu):\n", n_rows);
	if (!n_rows) {
		printf("  none\n");
		return;
	}
	for (i = 0; i < n_rows; i++)
		width = max(width, strlen(rows[i].name));
	printf("  %-*s  %-6s  %-8s  %-6s  %-4s  %s\n", (int)width, "NAME",
	       "LOADED", "ARCHIVED", "TYPE", "KIND", "PAYLOAD");
	for (i = 0; i < n_rows; i++) {
		const struct list_row *r = &rows[i];

		if (strsprintf(payload, sizeof(payload), "%.16s..",
			       r->payload) < 0 || !r->payload[0])
			strscpy_literal(payload, "?");
		printf("  %-*s  %-6s  %-8s  %-6s  %-4s  %s\n", (int)width,
		       r->name, r->loaded < 0 ? "?" : r->loaded ? "yes" : "no",
		       r->archived ? "yes" : "no", r->type ? r->type : "?",
		       r->kind ? r->kind : "?", payload);
	}
}

static void json_kv_string_or_null(struct json_emit *e, const char *key,
				   const char *s)
{
	if (s && s[0])
		json_kv_string(e, key, s);
	else
		json_kv_null(e, key);
}

static int list_rows_json(const struct list_row *rows, size_t n_rows)
{
	struct json_emit e = { .max = JSON_MAX_BYTES };
	int ret = 0;
	size_t i;

	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_arr_open(&e, "upatches");
	for (i = 0; i < n_rows; i++) {
		const struct list_row *r = &rows[i];

		json_obj_open(&e);
		json_kv_string(&e, "name", r->name);
		if (r->loaded < 0)
			json_kv_null(&e, "loaded");
		else
			json_kv_bool(&e, "loaded", r->loaded);
		json_kv_bool(&e, "archived", r->archived);
		json_kv_string_or_null(&e, "type", r->type);
		json_kv_string_or_null(&e, "payload_type", r->kind);
		json_kv_string_or_null(&e, "payload_sha256", r->payload);
		json_kv_string_or_null(&e, "error",
				       r->err ? strerror(-r->err) : NULL);
		json_obj_close(&e);
	}
	json_arr_close(&e);
	json_obj_close(&e);
	if (e.err) {
		pr_err("upatch list: cannot encode the JSON: %s",
		       strerror(-e.err));
		ret = 1;
	} else {
		printf("%s\n", e.buf);
	}
	xfree(e.buf, e.cap);
	return ret;
}

/*
 * Drift in either direction is the point: a persisted upatch that is
 * not loaded, or a loaded one with no persisted copy to survive a
 * reboot.
 */
static int cmd_upatch_list(int argc, const char **argv)
{
	struct dirent **persisted = NULL, **active = NULL;
	struct list_row *rows = NULL;
	int np, na, i, ret = 0, opt;
	size_t n_rows = 0;
	struct opt_parser p;
	bool json = false;

	OPT_INIT(&p, "upatch list", upatch_list_opts, &upatch_list_help, argc,
		 argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case UPATCH_LIST_JSON:
			json = true;
			break;
		case OPT_ARG:
			opt_usage(&p, "unexpected argument '%s'", p.value);
			return EXIT_USAGE;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}

	np = scandir(UPATCHES_DIR, &persisted, upatch_select, alphasort);
	if (np < 0)
		np = 0;
	na = scandir(BPFFS_UPATCHES_DIR, &active, is_not_dot, alphasort);
	if (na < 0)
		na = 0;
	if (np || na) {
		rows = xcalloc((size_t)np + (size_t)na, sizeof(*rows));
		if (!rows) {
			pr_err("upatch list: out of memory");
			ret = 1;
			goto out;
		}
	}

	for (i = 0; i < np; i++) {
		struct list_row *row = &rows[n_rows];

		if (list_archived(persisted[i]->d_name, row))
			continue;
		if (row->err || row->loaded < 0)
			ret = 1;
		n_rows++;
	}

	for (i = 0; i < na; i++) {
		char persist[PATH_MAX];
		char raw_name[UPATCH_NAME_MAX + 1];
		struct stat st;

		if (upatch_name_from_bpffs(raw_name, sizeof(raw_name),
					   active[i]->d_name))
			continue;
		if (strsprintf(persist, sizeof(persist), "%s/%s.upatch",
			       UPATCHES_DIR, raw_name) < 0)
			continue;
		if (stat(persist, &st) == 0)
			continue;
		list_pinned(raw_name, &rows[n_rows++]);
	}

	if (json) {
		if (list_rows_json(rows, n_rows))
			ret = 1;
	} else {
		list_rows_print(rows, n_rows);
	}

out:
	for (i = 0; i < np; i++)
		libc_free(persisted[i]);
	libc_free(persisted);
	for (i = 0; i < na; i++)
		libc_free(active[i]);
	libc_free(active);
	xfree(rows, size_mul((size_t)np + (size_t)na, sizeof(*rows)));
	return ret;
}

/*
 * The context and the descriptors trailing it mirror
 * tools/lib/bpf/skel_internal.h, which the loader writes and
 * BPF_PROG_TEST_RUN copies back. libbpf's load wrapper exposes no
 * signature or keyring, so the attr is built by hand.
 */

struct map_desc {
	int		map_fd;
	__u32		max_entries;
	__u64		initial_value;
};

struct prog_desc {
	int		prog_fd;
};

struct loader_ctx {
	__u32		sz;
	__u32		flags;
	__u32		log_level;
	__u32		log_size;
	__u64		log_buf;
	struct map_desc	maps[];
};

static const struct prog_desc *loader_progs(const struct loader_ctx *cx,
					    __u32 nr_maps)
{
	return (const void *)&cx->maps[nr_maps];
}

static int loader_map_create(__u32 value_size, const void *excl_prog_hash,
			     __u32 excl_prog_hash_sz)
{
	union bpf_attr attr = {};
	long fd;

	attr.map_type = BPF_MAP_TYPE_ARRAY;
	attr.key_size = 4;
	attr.value_size = value_size ? value_size : 4;
	attr.max_entries = 1;
	attr.excl_prog_hash = ptr_to_u64(excl_prog_hash);
	attr.excl_prog_hash_size = excl_prog_hash_sz;
	strscpy_literal(attr.map_name, "__loader.map");

	fd = syscall(__NR_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
	return (int)fd;
}

static int loader_map_update(int map_fd, const void *value, __u32 value_sz)
{
	union bpf_attr attr = {};
	__u8 zero[4] = {};
	__u32 key = 0;
	long ret;

	attr.map_fd = map_fd;
	attr.key = ptr_to_u64(&key);
	attr.value = ptr_to_u64(value_sz ? value : zero);
	attr.flags = 0;
	ret = syscall(__NR_bpf, BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
	return (int)ret;
}

static int loader_map_freeze(int map_fd)
{
	union bpf_attr attr = {};
	long ret;

	attr.map_fd = map_fd;
	ret = syscall(__NR_bpf, BPF_MAP_FREEZE, &attr, sizeof(attr));
	return (int)ret;
}

static int prog_load_signed(const struct bpf_insn *insns, size_t insn_cnt,
			    const char *prog_name,
			    const void *signature, __u32 signature_sz,
			    __s32 keyring_id, int loader_map_fd,
			    char *log_buf, size_t log_sz)
{
	union bpf_attr attr = {};
	int fd_array[1] = { loader_map_fd };
	long fd;

	attr.prog_type = BPF_PROG_TYPE_SYSCALL;
	attr.insn_cnt = (__u32)insn_cnt;
	attr.insns = ptr_to_u64(insns);
	attr.license = ptr_to_u64("Dual BSD/GPL");
	attr.prog_flags = BPF_F_SLEEPABLE;
	attr.log_level = log_buf ? 1 : 0;
	attr.log_size = (__u32)log_sz;
	attr.log_buf = ptr_to_u64(log_buf);
	attr.signature = ptr_to_u64(signature);
	attr.signature_size = signature_sz;
	attr.keyring_id = keyring_id;
	attr.fd_array = ptr_to_u64(fd_array);
	/*
	 * fd_array_cnt makes the verifier resolve the exclusive metadata
	 * map up front and fold its frozen contents into the signed buffer
	 * (insns || metadata). A signed load without it is rejected: the
	 * kernel refuses to bind a map through the sparse fd_array path.
	 */
	attr.fd_array_cnt = 1;
	memcpy(attr.prog_name, prog_name,
	       strnlen(prog_name, sizeof(attr.prog_name)));

	fd = syscall(__NR_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
	return (int)fd;
}

/* A NULL name attaches at the attach_btf_id the signed program carries. */
static int prog_attach_raw_tp(int prog_fd)
{
	union bpf_attr attr = {};
	long fd;

	attr.raw_tracepoint.name = 0;
	attr.raw_tracepoint.prog_fd = (__u32)prog_fd;
	fd = syscall(__NR_bpf, BPF_RAW_TRACEPOINT_OPEN, &attr, sizeof(attr));
	return fd >= 0 ? (int)fd : -errno;
}

static int prog_attach_cgroup_skb(int prog_fd,
				  enum bpf_attach_type attach_type);

static int prog_attach_btf_link(int prog_fd, enum bpf_attach_type attach_type)
{
	union bpf_attr attr = {};
	long fd;

	attr.link_create.prog_fd = (__u32)prog_fd;
	attr.link_create.target_fd = 0;
	attr.link_create.attach_type = attach_type;
	fd = syscall(__NR_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
	return fd >= 0 ? (int)fd : -errno;
}

static int prog_func_name(int prog_fd, const struct bpf_prog_info *base,
			  char *out, size_t cap)
{
	struct bpf_prog_info info = {};
	struct bpf_func_info fi;
	struct btf *btf;
	const struct btf_type *t;
	const char *name;
	void *recs;
	size_t recs_sz;
	__u32 len;
	int ret = 0;

	if (!out || cap == 0)
		return -EINVAL;
	out[0] = '\0';
	if (base->nr_func_info == 0 || base->func_info_rec_size == 0 ||
	    base->btf_id == 0)
		return -ENOENT;
	if (base->func_info_rec_size < sizeof(struct bpf_func_info))
		return -EINVAL;
	recs_sz = (size_t)base->nr_func_info * base->func_info_rec_size;
	recs = xmalloc(recs_sz);
	if (!recs)
		return -ENOMEM;

	info.nr_func_info = base->nr_func_info;
	info.func_info_rec_size = base->func_info_rec_size;
	info.func_info = ptr_to_u64(recs);
	len = sizeof(info);
	if (bpf_prog_get_info_by_fd(prog_fd, &info, &len) != 0) {
		ret = -errno;
		goto out_free;
	}
	memcpy(&fi, recs, sizeof(fi));
	btf = btf__load_from_kernel_by_id(base->btf_id);
	if (!btf) {
		ret = -errno;
		goto out_free;
	}
	t = btf__type_by_id(btf, fi.type_id);
	name = t ? btf__name_by_offset(btf, t->name_off) : NULL;
	if (!name || !name[0]) {
		ret = -ENOENT;
	} else if (strscpy(out, name, cap) < 0) {
		out[0] = '\0';
		ret = -ENAMETOOLONG;
	} else {
		ret = 0;
	}
	btf__free(btf);
out_free:
	xfree(recs, recs_sz);
	return ret;
}

static int cgroup_skb_attach_type_from_name(const char *name,
					    enum bpf_attach_type *attach_type)
{
	if (!name || !name[0])
		return -EINVAL;
	if (str_contains(name, "egress") || str_contains(name, "query") ||
	    str_contains(name, "send")) {
		*attach_type = BPF_CGROUP_INET_EGRESS;
		return 0;
	}
	if (str_contains(name, "ingress") || str_contains(name, "response") ||
	    str_contains(name, "recv") || str_contains(name, "receive")) {
		*attach_type = BPF_CGROUP_INET_INGRESS;
		return 0;
	}
	return -EINVAL;
}

static int prog_attach_cgroup_skb_fallback(int prog_fd,
					   const struct bpf_prog_info *info)
{
	enum bpf_attach_type attach_type;
	char func[128];
	int ret;

	ret = prog_func_name(prog_fd, info, func, sizeof(func));
	if (ret) {
		pr_err("upatch: program metadata says raw_tracepoint, but loaded program type is cgroup_skb and function name is unavailable; rebuild the upatch with cgroup_skb metadata");
		return ret;
	}
	ret = cgroup_skb_attach_type_from_name(func, &attach_type);
	if (ret) {
		pr_err("upatch: program metadata says raw_tracepoint, but loaded program type is cgroup_skb and function '%s' does not identify ingress or egress; rebuild the upatch with cgroup_skb metadata",
		       func);
		return ret;
	}
	pr_warn("upatch: program metadata says raw_tracepoint, but loaded program type is cgroup_skb; inferring %s from function '%s'",
		attach_type == BPF_CGROUP_INET_EGRESS ? "egress" : "ingress",
		func);
	ret = prog_attach_cgroup_skb(prog_fd, attach_type);
	if (ret >= 0)
		pr_info("upatch: attached cgroup_skb fallback as %s",
			attach_type == BPF_CGROUP_INET_EGRESS ?
			"egress" : "ingress");
	return ret;
}

static int prog_attach_default(int prog_fd)
{
	struct bpf_prog_info info = {};
	__u32 info_len = sizeof(info);
	enum bpf_attach_type attach_type;

	if (bpf_prog_get_info_by_fd(prog_fd, &info, &info_len) != 0)
		return -errno;

	switch (info.type) {
	case BPF_PROG_TYPE_LSM:
		attach_type = BPF_LSM_MAC;
		break;
	case BPF_PROG_TYPE_CGROUP_SKB:
		return prog_attach_cgroup_skb_fallback(prog_fd, &info);
	default:
		return prog_attach_raw_tp(prog_fd);
	}

	return prog_attach_btf_link(prog_fd, attach_type);
}

static int prog_attach_cgroup_skb(int prog_fd, enum bpf_attach_type attach_type)
{
	union bpf_attr attr = {};
	int cgroup_fd, ret;
	long fd;

	cgroup_fd = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (cgroup_fd < 0)
		return -errno;

	attr.link_create.prog_fd = (__u32)prog_fd;
	attr.link_create.target_fd = (__u32)cgroup_fd;
	attr.link_create.attach_type = attach_type;
	fd = syscall(__NR_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
	ret = fd >= 0 ? (int)fd : -errno;
	close(cgroup_fd);
	return ret;
}

static int prog_attach_netfilter_ipv6_pre_routing(int prog_fd)
{
	LIBBPF_OPTS(bpf_link_create_opts, opts,
		    .netfilter.pf = NFPROTO_IPV6,
		    .netfilter.hooknum = NF_INET_PRE_ROUTING,
		    .netfilter.priority = NF_IP6_PRI_RAW_BEFORE_DEFRAG,
		    .netfilter.flags = 0);

	return bpf_link_create(prog_fd, 0, BPF_NETFILTER, &opts);
}

/* The number after prefix in the file at path, up to INT_MAX. */
static int read_int_file(const char *path, const char *prefix)
{
	size_t skip = strlen(prefix);
	char buf[64];
	__u64 value;
	ssize_t n;
	int fd;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	n = read(fd, buf, sizeof(buf) - 1);
	if (n < 0) {
		int e = -errno;

		close(fd);
		return e;
	}
	close(fd);
	if (n == 0)
		return -EINVAL;
	buf[n] = '\0';
	if ((size_t)n < skip || memcmp(buf, prefix, skip) ||
	    parse_u64(buf + skip, digits(buf + skip, (size_t)n - skip),
		      INT_MAX, &value))
		return -EINVAL;
	return (int)value;
}

static int pmu_read_int(const char *pmu, const char *file, const char *prefix)
{
	char path[128];

	if (strsprintf(path, sizeof(path), "/sys/bus/event_source/devices/%s/%s",
		       pmu, file) < 0)
		return -E2BIG;
	return read_int_file(path, prefix);
}

/*
 * A perf event of the kprobe or uprobe PMU on every CPU at name, a kernel
 * symbol or a binary's path, and offset.
 */
static int perf_event_open_probe(const char *pmu, const char *name,
				 __u64 offset, bool retprobe)
{
	struct perf_event_attr attr = {};
	int type, bit;
	long fd;

	type = pmu_read_int(pmu, "type", "");
	if (type < 0)
		return type;
	attr.size = sizeof(attr);
	attr.type = (__u32)type;
	attr.config1 = ptr_to_u64(name);
	attr.config2 = offset;
	if (retprobe) {
		bit = pmu_read_int(pmu, "format/retprobe", "config:");
		if (bit < 0)
			return bit;
		if (bit >= 64)
			return -EINVAL;
		attr.config |= 1ULL << bit;
	}

	fd = syscall(__NR_perf_event_open, &attr,
		     -1 /* pid */, 0 /* cpu */,
		     -1 /* group_fd */, PERF_FLAG_FD_CLOEXEC);
	return fd >= 0 ? (int)fd : -errno;
}

/* The program reads the cookie with bpf_get_attach_cookie(). */
static int prog_attach_perf_event(int prog_fd, int perf_fd, __u64 cookie)
{
	union bpf_attr attr = {};
	long fd;

	attr.link_create.prog_fd = (__u32)prog_fd;
	attr.link_create.target_fd = (__u32)perf_fd;
	attr.link_create.attach_type = BPF_PERF_EVENT;
	attr.link_create.perf_event.bpf_cookie = cookie;
	fd = syscall(__NR_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
	return fd >= 0 ? (int)fd : -errno;
}

static const char *attach_kind_name(__u32 kind)
{
	switch (kind) {
	case UPATCH_ATTACH_RAW_TRACEPOINT:
		return "raw_tracepoint";
	case UPATCH_ATTACH_KPROBE:
		return "kprobe";
	case UPATCH_ATTACH_KRETPROBE:
		return "kretprobe";
	case UPATCH_ATTACH_CGROUP_SKB_INGRESS:
		return "cgroup_skb/ingress";
	case UPATCH_ATTACH_CGROUP_SKB_EGRESS:
		return "cgroup_skb/egress";
	case UPATCH_ATTACH_FMOD_RET:
		return "fmod_ret";
	case UPATCH_ATTACH_NETFILTER_IPV6_PRE_ROUTING:
		return "netfilter/ipv6-pre-routing";
	case UPATCH_ATTACH_UPROBE_MULTI:
		return "uprobe.multi";
	case UPATCH_ATTACH_XDP:
		return "xdp";
	case UPATCH_ATTACH_TCX_INGRESS:
		return "tcx/ingress";
	case UPATCH_ATTACH_TCX_EGRESS:
		return "tcx/egress";
	case UPATCH_ATTACH_KPROBE_MULTI:
		return "kprobe.multi";
	case UPATCH_ATTACH_KRETPROBE_MULTI:
		return "kretprobe.multi";
	case UPATCH_ATTACH_URETPROBE_MULTI:
		return "uretprobe.multi";
	case UPATCH_ATTACH_UPROBE:
	case UPATCH_ATTACH_UPROBE_PLAN:
		return "uprobe";
	case UPATCH_ATTACH_URETPROBE:
	case UPATCH_ATTACH_URETPROBE_PLAN:
		return "uretprobe";
	case UPATCH_ATTACH_USDT:
		return "usdt";
	default:
		return "unknown";
	}
}

/*
 * UPATCH_ATTACH_RAW_TRACEPOINT is the kind of every program the builder
 * gave none of its own: fentry, fexit, lsm and tp_btf. The link says which.
 */
static const char *link_kind_name(const struct prog_spec *spec, int link_fd)
{
	struct bpf_link_info info = {};
	__u32 len = sizeof(info);
	const char *kind = NULL;

	if (spec->kind == UPATCH_ATTACH_RAW_TRACEPOINT &&
	    !bpf_link_get_info_by_fd(link_fd, &info, &len))
		kind = upatch_tracing_link_kind(&info);
	return kind ? kind : attach_kind_name(spec->kind);
}

static int uprobe_target_unread(const char *path, int err)
{
	pr_err("upatch: uprobe target %s cannot be read: %s", path,
	       strerror(err));
	return -err;
}

static int uprobe_target_open(struct prog_spec *spec, int root_fd)
{
	const char *path = spec->uprobe_path;
	int fd, overlay;

	fd = elf_target_open(root_fd, path, &spec->target_stat);
	if (fd == -ESTALE)
		pr_err("upatch: uprobe target %s is not a regular file", path);
	else if (fd < 0)
		pr_err("upatch: uprobe target %s cannot be opened: %s", path,
		       strerror(-fd));
	if (fd < 0)
		return fd;
	overlay = on_overlayfs(fd);
	if (!overlay)
		return fd;
	close(fd);
	if (overlay < 0)
		return uprobe_target_unread(path, -overlay);
	pr_err("upatch: uprobe target %s is on overlayfs, where the first write to the file takes it out of its probes; probe the file in the directory of its layer",
	       path);
	return -EMEDIUMTYPE;
}

static int uprobe_target_check(const struct prog_spec *spec, int fd)
{
	char have[2 * UPATCH_BUILD_ID_MAX + 1];
	char want[2 * UPATCH_BUILD_ID_MAX + 1];
	const char *path = spec->uprobe_path;
	__u8 build_id[UPATCH_BUILD_ID_MAX];
	__u32 build_id_len = 0, i;
	struct stat st;
	int ret;

	if (fstat(fd, &st) != 0)
		return uprobe_target_unread(path, errno);
	if (st.st_dev != spec->target_stat.st_dev ||
	    st.st_ino != spec->target_stat.st_ino) {
		pr_err("upatch: uprobe target %s was replaced while it was opened",
		       path);
		return -ESTALE;
	}
	for (i = 0; i < spec->nr_uprobe_offsets; i++) {
		if (spec->uprobe_offsets[i] < (__u64)st.st_size)
			continue;
		pr_err("upatch: uprobe target %s has %lld bytes, the upatch probes offset 0x%llx",
		       path, (__s64)st.st_size, spec->uprobe_offsets[i]);
		return -ERANGE;
	}
	for (i = 0; spec->usdt_ref_ctr_offsets && i < spec->nr_uprobe_offsets; i++) {
		if (spec->usdt_ref_ctr_offsets[i] < (__u64)st.st_size)
			continue;
		pr_err("upatch: uprobe target %s has %lld bytes, the upatch has a usdt semaphore at offset 0x%llx",
		       path, (__s64)st.st_size, spec->usdt_ref_ctr_offsets[i]);
		return -ERANGE;
	}
	ret = elf_build_id_fd(fd, build_id, &build_id_len);
	if (ret) {
		pr_err("upatch: uprobe target %s has no build ID shirudo can read",
		       path);
		return ret == -EACCES || ret == -EPERM ? ret : -ESTALE;
	}
	if (build_id_len == spec->build_id_len &&
	    !memcmp(build_id, spec->build_id, build_id_len))
		return 0;
	hex_encode(build_id, build_id_len, have);
	hex_encode(spec->build_id, spec->build_id_len, want);
	pr_err("upatch: uprobe target %s has build ID %s, the upatch was built for %s",
	       path, have, want);
	return -ESTALE;
}

/* 0, or the -errno of the first target that fails, which *failed names. */
static int prepare_uprobe_targets(struct prog_spec *specs, __u32 nr_progs,
				  int root_fd, const char **failed)
{
	__u32 i;

	for (i = 0; i < nr_progs; i++) {
		struct prog_spec *spec = &specs[i];
		int fd, ret;

		if (!kind_has_uprobe_target(spec->kind))
			continue;
		*failed = spec->uprobe_path;
		/* The specs name registers of the machine the binary was built for. */
		if (kind_is_usdt(spec->kind) &&
		    spec->usdt_machine != usdt_host_machine()) {
			pr_err("upatch: uprobe target %s was built for another machine than this host",
			       spec->uprobe_path);
			return -ESTALE;
		}
		fd = uprobe_target_open(spec, root_fd);
		if (fd < 0)
			return fd;
		ret = uprobe_target_check(spec, fd);
		if (ret) {
			close(fd);
			return ret;
		}
		spec->target_fd = fd;
	}
	return 0;
}

/* The BPF cookie of each usdt site, its spec id, as usdt.bpf.h reads it. */
static __u64 *usdt_cookies(const struct prog_spec *spec)
{
	__u64 *cookies;
	__u32 i;

	cookies = xcalloc(spec->nr_uprobe_offsets, sizeof(*cookies));
	if (!cookies)
		return NULL;
	for (i = 0; i < spec->nr_uprobe_offsets; i++)
		cookies[i] = spec->usdt_spec_ids[i];
	return cookies;
}

static int prog_attach_uprobe_multi(int prog_fd,
				    const struct prog_spec *spec)
{
	union bpf_attr attr = {};
	__u64 *cookies = NULL;
	long fd;

	if (spec->target_fd < 0 || !spec->uprobe_path ||
	    !spec->uprobe_offsets || !spec->nr_uprobe_offsets)
		return -EINVAL;
	attr.link_create.prog_fd = (__u32)prog_fd;
	attr.link_create.attach_type = BPF_TRACE_UPROBE_MULTI;
	attr.link_create.uprobe_multi.offsets =
		ptr_to_u64(spec->uprobe_offsets);
	attr.link_create.uprobe_multi.cnt = spec->nr_uprobe_offsets;
	attr.link_create.uprobe_multi.flags = BPF_F_UPROBE_MULTI_PATH_FD;
	if (spec->kind == UPATCH_ATTACH_URETPROBE_MULTI)
		attr.link_create.uprobe_multi.flags |= BPF_F_UPROBE_MULTI_RETURN;
	if (kind_is_usdt(spec->kind)) {
		cookies = usdt_cookies(spec);
		if (!cookies)
			return -ENOMEM;
		attr.link_create.uprobe_multi.cookies = ptr_to_u64(cookies);
		attr.link_create.uprobe_multi.ref_ctr_offsets =
			ptr_to_u64(spec->usdt_ref_ctr_offsets);
	}
	attr.link_create.uprobe_multi.path_fd = (__u32)spec->target_fd;
	fd = syscall(__NR_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
	if (fd < 0)
		fd = -errno;
	xfree(cookies, (size_t)spec->nr_uprobe_offsets * sizeof(*cookies));
	return (int)fd;
}

struct uprobe_event {
	__u64	offset;
	int	target_fd;
	bool	retprobe;
	int	perf_fd;
};

static int uprobe_event_open(void *ctx)
{
	struct uprobe_event *event = ctx;
	char path[32];

	if (strsprintf(path, sizeof(path), "self/fd/%d", event->target_fd) < 0)
		return -E2BIG;
	event->perf_fd = perf_event_open_probe("uprobe", path, event->offset,
					       event->retprobe);
	return min(event->perf_fd, 0);
}

/*
 * The kernel takes the binary of a uprobe event as a path and resolves it
 * as the caller would. /proc/self/fd/<n> names the checked descriptor only
 * where no mount of the caller's namespace covers /proc, so the path is
 * resolved from a procfs that is mounted nowhere: the probe lands in the
 * inode behind target_fd, whatever its path names by now.
 */
static int perf_event_open_uprobe_fd(int target_fd, __u64 offset, bool retprobe)
{
	struct uprobe_event event = {
		.offset = offset, .target_fd = target_fd, .retprobe = retprobe,
		.perf_fd = -1,
	};
	int proc_fd, ret;

	proc_fd = proc_private_open();
	if (proc_fd < 0)
		return proc_fd;
	ret = call_in_dir(proc_fd, uprobe_event_open, &event);
	close(proc_fd);
	if (ret && event.perf_fd >= 0)
		close(event.perf_fd);
	return ret ? ret : event.perf_fd;
}

static int perf_event_open_uprobe(const struct prog_spec *spec)
{
	if (spec->target_fd < 0 || !spec->uprobe_offsets || spec->nr_uprobe_offsets != 1)
		return -EINVAL;
	return perf_event_open_uprobe_fd(spec->target_fd, spec->uprobe_offsets[0],
					 spec->kind == UPATCH_ATTACH_URETPROBE);
}

static int prog_attach_kprobe_multi(int prog_fd, const struct prog_spec *spec)
{
	union bpf_attr attr = {};
	long fd;

	if (!spec->kprobe_syms || !spec->nr_kprobe_syms)
		return -EINVAL;
	attr.link_create.prog_fd = (__u32)prog_fd;
	attr.link_create.attach_type = BPF_TRACE_KPROBE_MULTI;
	attr.link_create.kprobe_multi.syms = ptr_to_u64(spec->kprobe_syms);
	attr.link_create.kprobe_multi.cnt = spec->nr_kprobe_syms;
	if (spec->kind == UPATCH_ATTACH_KRETPROBE_MULTI)
		attr.link_create.kprobe_multi.flags = BPF_F_KPROBE_MULTI_RETURN;
	fd = syscall(__NR_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
	return fd >= 0 ? (int)fd : -errno;
}

static int prog_attach_for_spec(int prog_fd,
				const struct prog_spec *spec)
{
	int perf_fd, link_fd;

	switch (spec->kind) {
	case UPATCH_ATTACH_RAW_TRACEPOINT:
		return prog_attach_default(prog_fd);
	case UPATCH_ATTACH_CGROUP_SKB_INGRESS:
		return prog_attach_cgroup_skb(prog_fd,
					      BPF_CGROUP_INET_INGRESS);
	case UPATCH_ATTACH_CGROUP_SKB_EGRESS:
		return prog_attach_cgroup_skb(prog_fd,
					      BPF_CGROUP_INET_EGRESS);
	case UPATCH_ATTACH_FMOD_RET:
		return prog_attach_btf_link(prog_fd, BPF_MODIFY_RETURN);
	case UPATCH_ATTACH_NETFILTER_IPV6_PRE_ROUTING:
		return prog_attach_netfilter_ipv6_pre_routing(prog_fd);
	case UPATCH_ATTACH_UPROBE_MULTI:
	case UPATCH_ATTACH_URETPROBE_MULTI:
	case UPATCH_ATTACH_USDT:
		return prog_attach_uprobe_multi(prog_fd, spec);
	case UPATCH_ATTACH_KPROBE_MULTI:
	case UPATCH_ATTACH_KRETPROBE_MULTI:
		return prog_attach_kprobe_multi(prog_fd, spec);
	case UPATCH_ATTACH_KPROBE:
	case UPATCH_ATTACH_KRETPROBE:
		perf_fd = perf_event_open_probe("kprobe", spec->target, spec->offset,
						spec->kind == UPATCH_ATTACH_KRETPROBE);
		break;
	case UPATCH_ATTACH_UPROBE:
	case UPATCH_ATTACH_URETPROBE:
		perf_fd = perf_event_open_uprobe(spec);
		break;
	default:
		return -EINVAL;
	}
	if (perf_fd < 0)
		return perf_fd;
	link_fd = prog_attach_perf_event(prog_fd, perf_fd, 0);
	close(perf_fd);
	return link_fd;
}

/* The root of the unified cgroup hierarchy. */
#define ROOT_CGROUP_ID		1ULL

/*
 * The site a kprobe, uprobe, cgroup or netfilter program attaches at is
 * named by the caller, and the caller's cgroup namespace and mount of
 * the cgroup tree, network namespace and sysfs are root's to arrange:
 * a cgroup_skb program attached under a namespace root or a bind mount
 * of a subtree guards a corner, a netfilter program in a namespace of
 * its own guards nothing, a kprobe opened through a sysfs that names
 * another PMU lands elsewhere, and each is measured as loaded. What the
 * kernel reports about the link is compared with the spec before the
 * link is pinned; -EXDEV when they differ. A uprobe's file name is not:
 * the descriptor it was opened through fixes the inode, and the name the
 * kernel reports can differ from the signed path by a symlink.
 */
struct usdt_link_sites {
	__u64	*offsets;
	__u64	*ref_ctr_offsets;
	__u64	*cookies;
};

static int usdt_link_read(int link_fd, __u32 count, struct usdt_link_sites *sites)
{
	struct bpf_link_info info = {};
	__u32 len = sizeof(info);

	sites->offsets = xcalloc(count, sizeof(__u64));
	sites->ref_ctr_offsets = xcalloc(count, sizeof(__u64));
	sites->cookies = xcalloc(count, sizeof(__u64));
	if (!sites->offsets || !sites->ref_ctr_offsets || !sites->cookies)
		return -ENOMEM;
	info.uprobe_multi.offsets = ptr_to_u64(sites->offsets);
	info.uprobe_multi.ref_ctr_offsets = ptr_to_u64(sites->ref_ctr_offsets);
	info.uprobe_multi.cookies = ptr_to_u64(sites->cookies);
	info.uprobe_multi.count = count;
	if (bpf_link_get_info_by_fd(link_fd, &info, &len))
		return -errno;
	return info.uprobe_multi.count == count ? 0 : -EXDEV;
}

/*
 * The sites, semaphores and cookies of a usdt link, which the kernel
 * reports in the order they were given, against the signed ones.
 */
static int usdt_link_matches(int link_fd, const struct prog_spec *spec)
{
	struct usdt_link_sites sites = {};
	__u32 i, count = spec->nr_uprobe_offsets;
	size_t size = (size_t)count * sizeof(__u64);
	int ret;

	ret = usdt_link_read(link_fd, count, &sites);
	for (i = 0; !ret && i < count; i++) {
		if (sites.offsets[i] != spec->uprobe_offsets[i] ||
		    sites.ref_ctr_offsets[i] != spec->usdt_ref_ctr_offsets[i] ||
		    sites.cookies[i] != spec->usdt_spec_ids[i])
			ret = -EXDEV;
	}
	xfree(sites.offsets, size);
	xfree(sites.ref_ctr_offsets, size);
	xfree(sites.cookies, size);
	return ret;
}

static int link_matches_spec(int link_fd,
			     const struct prog_spec *spec, __u32 ifindex)
{
	char func[UPATCH_ATTACH_TARGET_MAX] = {};
	struct bpf_link_info info = {};
	__u32 len = sizeof(info);
	bool ret;

	if (spec->kind == UPATCH_ATTACH_KPROBE ||
	    spec->kind == UPATCH_ATTACH_KRETPROBE) {
		info.perf_event.kprobe.func_name = ptr_to_u64(func);
		info.perf_event.kprobe.name_len = sizeof(func);
	}
	if (bpf_link_get_info_by_fd(link_fd, &info, &len))
		return -errno;
	if (info.type == BPF_LINK_TYPE_CGROUP)
		return info.cgroup.cgroup_id == ROOT_CGROUP_ID ?
		       0 : -EXDEV;
	switch (spec->kind) {
	case UPATCH_ATTACH_XDP:
		if (info.type != BPF_LINK_TYPE_XDP || !ifindex ||
		    info.xdp.ifindex != ifindex)
			return -EXDEV;
		/* The caller's namespace was checked before the devices were read. */
		return 0;
	case UPATCH_ATTACH_TCX_INGRESS:
	case UPATCH_ATTACH_TCX_EGRESS:
		/* A program of this type attaches in either direction. */
		if (info.type != BPF_LINK_TYPE_TCX || !ifindex ||
		    info.tcx.ifindex != ifindex ||
		    info.tcx.attach_type != (__u32)tcx_attach_type(spec->kind))
			return -EXDEV;
		return 0;
	case UPATCH_ATTACH_CGROUP_SKB_INGRESS:
	case UPATCH_ATTACH_CGROUP_SKB_EGRESS:
		return -EXDEV;
	case UPATCH_ATTACH_NETFILTER_IPV6_PRE_ROUTING:
		if (info.type != BPF_LINK_TYPE_NETFILTER ||
		    info.netfilter.pf != NFPROTO_IPV6 ||
		    info.netfilter.hooknum != NF_INET_PRE_ROUTING ||
		    info.netfilter.priority != NF_IP6_PRI_RAW_BEFORE_DEFRAG)
			return -EXDEV;
		return netns_initial();
	case UPATCH_ATTACH_KPROBE:
	case UPATCH_ATTACH_KRETPROBE:
		ret = spec->kind == UPATCH_ATTACH_KRETPROBE;
		if (info.type != BPF_LINK_TYPE_PERF_EVENT ||
		    info.perf_event.type != (ret ? BPF_PERF_EVENT_KRETPROBE :
						   BPF_PERF_EVENT_KPROBE) ||
		    info.perf_event.kprobe.name_len > sizeof(func) ||
		    info.perf_event.kprobe.offset != spec->offset ||
		    strcmp(func, spec->target))
			return -EXDEV;
		return 0;
	case UPATCH_ATTACH_UPROBE:
	case UPATCH_ATTACH_URETPROBE:
		ret = spec->kind == UPATCH_ATTACH_URETPROBE;
		if (info.type != BPF_LINK_TYPE_PERF_EVENT ||
		    info.perf_event.type != (ret ? BPF_PERF_EVENT_URETPROBE :
						   BPF_PERF_EVENT_UPROBE) ||
		    spec->nr_uprobe_offsets != 1 ||
		    info.perf_event.uprobe.offset != spec->uprobe_offsets[0] ||
		    info.perf_event.uprobe.ref_ctr_offset)
			return -EXDEV;
		return 0;
	case UPATCH_ATTACH_UPROBE_MULTI:
	case UPATCH_ATTACH_URETPROBE_MULTI:
		ret = spec->kind == UPATCH_ATTACH_URETPROBE_MULTI;
		if (info.type != BPF_LINK_TYPE_UPROBE_MULTI ||
		    info.uprobe_multi.count != spec->nr_uprobe_offsets ||
		    !!(info.uprobe_multi.flags & BPF_F_UPROBE_MULTI_RETURN) != ret)
			return -EXDEV;
		return 0;
	case UPATCH_ATTACH_USDT:
		if (info.type != BPF_LINK_TYPE_UPROBE_MULTI ||
		    info.uprobe_multi.count != spec->nr_uprobe_offsets ||
		    (info.uprobe_multi.flags & BPF_F_UPROBE_MULTI_RETURN))
			return -EXDEV;
		return usdt_link_matches(link_fd, spec);
	case UPATCH_ATTACH_KPROBE_MULTI:
	case UPATCH_ATTACH_KRETPROBE_MULTI:
		ret = spec->kind == UPATCH_ATTACH_KRETPROBE_MULTI;
		if (info.type != BPF_LINK_TYPE_KPROBE_MULTI ||
		    info.kprobe_multi.count != spec->nr_kprobe_syms ||
		    !!(info.kprobe_multi.flags & BPF_F_KPROBE_MULTI_RETURN) != ret)
			return -EXDEV;
		return 0;
	case UPATCH_ATTACH_FMOD_RET:
		if (info.type != BPF_LINK_TYPE_TRACING ||
		    info.tracing.attach_type != BPF_MODIFY_RETURN)
			return -EXDEV;
		return 0;
	default:
		if (info.type != BPF_LINK_TYPE_RAW_TRACEPOINT &&
		    info.type != BPF_LINK_TYPE_TRACING)
			return -EXDEV;
		return 0;
	}
}

static int obj_pin(int fd, const char *path)
{
	union bpf_attr attr = {};
	long ret;

	attr.pathname = ptr_to_u64(path);
	attr.bpf_fd = (__u32)fd;
	ret = syscall(__NR_bpf, BPF_OBJ_PIN, &attr, sizeof(attr));
	return ret >= 0 ? 0 : -errno;
}

static int open_upatch_pin_dir(const char *name)
{
	char path[PATH_MAX];
	int root, fd;

	if (upatch_pin_path(path, sizeof(path), name, NULL))
		return -ENAMETOOLONG;
	root = bpffs_root_open();
	if (root < 0)
		return root == -ENOENT ? -ENODEV : root;
	fd = open_beneath_same_mount(root, path + sizeof(BPFFS_DIR), O_RDONLY | O_DIRECTORY);
	close(root);
	return fd;
}

static int pin_grant_request(int fd, __u32 command)
{
	int ret = ioctl(fd, command, 0);

	if (ret < 0 && errno == SHIRUDO_PIN_GRANT_ACK)
		return 0;
	return ret < 0 ? -errno : -EPROTO;
}

/* Holding fd prevents inode reuse until the task no longer has authority. */
static int pin_grant_open(const char *name)
{
	int fd, ret;

	fd = open_upatch_pin_dir(name);
	if (fd < 0)
		return fd;
	ret = pin_grant_request(fd, SHIRUDO_PIN_GRANT_BEGIN);
	if (ret) {
		close(fd);
		return ret;
	}
	return fd;
}

static void pin_grant_close(int *fd)
{
	if (*fd < 0)
		return;
	if (pin_grant_request(*fd, SHIRUDO_PIN_GRANT_END)) {
		pr_err("upatch: cannot release pin deletion authority; terminating");
		_exit(EXIT_FAILURE);
	}
	close(*fd);
}

/*
 * A pin a load left when it died before its link is bound to maps nothing
 * reaches any more: replace it.
 */
static int obj_repin(int fd, const char *path)
{
	if (unlink(path) && errno != ENOENT)
		return -errno;
	return obj_pin(fd, path);
}

static int mkdir_if_absent(const char *path, mode_t mode, bool *made)
{
	if (mkdir(path, mode) == 0) {
		if (made)
			*made = true;
		return 0;
	}
	return errno == EEXIST ? 0 : -errno;
}

static void count_attach_progs(const struct prog_spec *specs,
			       __u32 nr_progs, __u32 *out)
{
	__u32 i, n = 0;

	for (i = 0; i < nr_progs; i++) {
		if (specs[i].role == UPATCH_PROG_ROLE_ATTACH)
			n++;
	}
	*out = n;
}

static int prog_pin_path(char *pin, size_t sz, const char *dir,
			 const char *serializers_dir,
			 const struct prog_spec *spec,
			 __u32 attach_count, __u32 attach_idx)
{
	if (spec->role == UPATCH_PROG_ROLE_SERIALIZER)
		return path_join(pin, sz, serializers_dir, spec->map);
	if (spec->role == UPATCH_PROG_ROLE_TEST_RUN)
		return path_join(pin, sz, dir, "test");
	if (attach_count == 1)
		return path_join(pin, sz, dir, "link");
	return upatch_link_pin(pin, sz, dir, attach_idx);
}

/* What a message calls the kind of a device program; its prefix is attach_kind_name(). */
static const char *device_kind_label(__u32 kind)
{
	return kind == UPATCH_ATTACH_XDP ? "XDP" : attach_kind_name(kind);
}

/*
 * Links exist only per device, so with none attached the pin is what keeps
 * the program loaded, and its index is what ties a link to the program a
 * plan names.
 */
static int pin_device_prog(int prog_fd, const char *name, __u32 kind,
			   __u32 index)
{
	char pin[PATH_MAX];
	int ret;

	if (upatch_dev_prog_pin(pin, sizeof(pin), name, kind, index))
		return -ENAMETOOLONG;
	ret = obj_repin(prog_fd, pin);
	if (ret)
		pr_err("upatch: cannot pin %s program %s: %s",
		       device_kind_label(kind), pin, strerror(-ret));
	return ret;
}

static const char *xdp_device_name(const struct xdp_device *dev)
{
	return dev->name[0] ? dev->name : "?";
}

/* err is an enum xdp_attach_err or tcx_attach_err, or a negative errno. */
static bool device_attach_refused(int err)
{
	return xdp_attach_refused(err) || tcx_attach_refused(err);
}

static const char *device_attach_strerror(int err)
{
	return err >= TCX_ERR_CHAIN_FULL ? tcx_attach_strerror(err) :
					   xdp_attach_strerror(err);
}

static int device_attach_errno(int err)
{
	if (err >= PROBE_ERR_SITE)
		return probe_attach_errno(err);
	return err >= TCX_ERR_CHAIN_FULL ? tcx_attach_errno(err) :
					   xdp_attach_errno(err);
}

/*
 * A link of a plan that its device or its file refused, as the eventlog
 * records it. A build ID makes it a link into a file, at offset.
 */
struct link_refusal {
	char	program[CHAIN_LINK_PROGRAM_MAX + 1];
	char	device[XDP_IFNAME_MAX];
	char	build_id[CHAIN_LINK_BUILD_ID_MAX + 1];
	__u32	ifindex;
	__u32	offset;
	/* An enum xdp_attach_err, tcx_attach_err or probe_attach_err. */
	int	err;
};

struct link_refusals {
	struct link_refusal	*list;
	size_t			nr;
};

static void link_refusals_free(struct link_refusals *refused)
{
	xfree(refused->list, size_mul(refused->nr, sizeof(*refused->list)));
	*refused = (struct link_refusals){};
}

static int link_refusals_add(struct link_refusals *refused,
			     const char *program, const struct xdp_device *dev,
			     __u32 ifindex, int err)
{
	struct link_refusal *grown, *r;

	grown = xreallocarray(refused->list, refused->nr, refused->nr + 1,
			      sizeof(*grown));
	if (!grown)
		return -ENOMEM;
	refused->list = grown;
	r = &grown[refused->nr];
	*r = (struct link_refusal){ .ifindex = ifindex, .err = err };
	if (strscpy(r->program, program, sizeof(r->program)) < 0 ||
	    strscpy(r->device, dev->name, sizeof(r->device)) < 0)
		return -EINVAL;
	refused->nr++;
	return 0;
}

static int link_refusals_add_probe(struct link_refusals *refused,
				   const char *program,
				   const struct attach_probe *probe, int err)
{
	struct link_refusal *grown, *r;

	grown = xreallocarray(refused->list, refused->nr, refused->nr + 1,
			      sizeof(*grown));
	if (!grown)
		return -ENOMEM;
	refused->list = grown;
	r = &grown[refused->nr];
	*r = (struct link_refusal){ .offset = probe->offset, .err = err };
	if (strscpy(r->program, program, sizeof(r->program)) < 0)
		return -EINVAL;
	hex_encode(probe->build_id, probe->build_id_len, r->build_id);
	refused->nr++;
	return 0;
}

struct tcx_links;

/* What a load attaches its device programs by. */
struct device_plan {
	const struct attach_plan	*plan;		/* NULL without one */
	const struct attach_program	*programs;	/* of the script */
	struct link_refusals		*refused;	/* NULL at boot restore */
	struct tcx_links		*tcx;
	int				root_fd;	/* of the files its links go into */
};

/*
 * 0 with the link pinned at pin, an enum xdp_attach_err or a negative errno,
 * and in *dev the device as it was before the attach, without a name when it
 * could not be read. Unpinned, a closed link detaches, so a failure here
 * leaves the device as it was.
 */
static int xdp_attach_one(int prog_fd, const struct prog_spec *spec,
			  __u32 ifindex, const char *pin,
			  struct xdp_device *dev)
{
	LIBBPF_OPTS(bpf_link_create_opts, opts, .flags = XDP_FLAGS_DRV_MODE);
	__u64 features = 0;
	int fd, ret;

	ret = xdp_device_read(ifindex, dev);
	if (ret)
		return ret;
	/* Before the attach: it can reconfigure a NIC, and reconcile retries. */
	ret = xdp_device_features(ifindex, &features);
	if (ret)
		return ret;
	if (xdp_multibuf_refused(features))
		return XDP_ERR_NO_MULTIBUF;
	fd = bpf_link_create(prog_fd, (int)ifindex, BPF_XDP, &opts);
	if (xdp_attach_unsupported(fd, features))
		return XDP_ERR_NO_NATIVE;
	if (fd == -EBUSY || fd == -EEXIST)
		return XDP_ERR_OCCUPIED;
	/* Not a kernel without the link type: EOPNOTSUPP would read as one. */
	if (xdp_driver_refused(fd)) {
		pr_info("xdp: the driver of %s refused the program: %s",
			xdp_device_name(dev), strerror(-fd));
		return XDP_ERR_DRIVER_SETTINGS;
	}
	if (fd < 0)
		return fd;
	ret = link_matches_spec(fd, spec, ifindex);
	if (ret == -EXDEV)
		ret = XDP_ERR_LINK_SCOPE;
	if (!ret)
		ret = obj_pin(fd, pin);
	close(fd);
	return ret;
}

/*
 * The tcx links, programs and orders of every loaded upatch, read when
 * the first of them is needed.
 */
struct tcx_links {
	struct tcx_members	members;
	bool			read;
	int			err;
};

/* A failed read is not tried again: every later link gets its error. */
static int tcx_links_read(struct tcx_links *links)
{
	char stale[UPATCH_NAME_MAX + 1];

	if (links->read)
		return links->err;
	links->read = true;
	links->err = upatch_tcx_members(&links->members, stale);
	if (links->err == -ESTALE)
		pr_err("tcx: the archive of %s is not what was loaded (tampered)",
		       stale);
	return links->err;
}

static void tcx_links_free(struct tcx_links *links)
{
	tcx_members_free(&links->members);
	*links = (struct tcx_links){};
}

/* A link to make: a program of a upatch on a device. */
struct device_attach {
	const char		*upatch;
	__u32			program;
	const struct prog_spec	*spec;
	int			prog_fd;
	__u32			ifindex;
	/* The n of the pin link_<n> the link gets. */
	__u32			pin;
	struct tcx_links	*tcx;
};

/*
 * As xdp_attach_one(), with an enum tcx_attach_err for its kind. The link
 * goes into the chain of the device and direction at its place among the
 * tcx links of the loaded upatches, which it then is one of.
 */
static int tcx_attach_one(const struct device_attach *a, const char *pin,
			  struct xdp_device *dev)
{
	struct bpf_link_info info = {};
	__u32 len = sizeof(info);
	int fd, ret;

	ret = xdp_device_read(a->ifindex, dev);
	if (ret)
		return ret;
	ret = tcx_links_read(a->tcx);
	if (ret)
		return ret;
	ret = tcx_link_attach(a->prog_fd, a->ifindex,
			      tcx_attach_type(a->spec->kind), &a->tcx->members,
			      a->upatch, a->program, &fd);
	if (ret)
		return ret;
	ret = link_matches_spec(fd, a->spec, a->ifindex);
	if (ret == -EXDEV)
		ret = TCX_ERR_LINK_SCOPE;
	if (!ret && bpf_link_get_info_by_fd(fd, &info, &len))
		ret = -errno;
	if (!ret)
		ret = obj_pin(fd, pin);
	if (!ret) {
		struct tcx_member link = {
			.link_id = info.id, .program = a->program, .pin = a->pin,
			.ifindex = a->ifindex, .type = info.tcx.attach_type,
			.upatch = a->upatch,
		};

		ret = tcx_members_add(&a->tcx->members, &link);
		/* A link the later ones are not placed against must not stay. */
		if (ret)
			unlink(pin);
	}
	close(fd);
	return ret;
}

/* The link detaches some time after its pin is gone. */
static int link_unpin(const char *upatch, const char *pin)
{
	int grant __cleanup(pin_grant_close) = -1;

	grant = pin_grant_open(upatch);
	if (grant < 0)
		return grant;
	return unlink(pin) ? -errno : 0;
}

/*
 * Creates a link again at its place in its chain. The kernel moves no link
 * within a chain and takes no program twice, so the pin goes first and the
 * device runs without the program until the new link is made. A failure
 * after that leaves the link missing, which the next reconcile pass
 * attaches.
 */
static int tcx_link_move(struct tcx_links *tcx, const struct tcx_member *link)
{
	const struct prog_spec spec = {
		.role = UPATCH_PROG_ROLE_ATTACH,
		.kind = link->type == BPF_TCX_EGRESS ? UPATCH_ATTACH_TCX_EGRESS :
						      UPATCH_ATTACH_TCX_INGRESS,
	};
	char name[UPATCH_NAME_MAX + 1], dir[PATH_MAX], pin[PATH_MAX + 32];
	struct device_attach a = {
		.upatch = name, .program = link->program, .spec = &spec,
		.ifindex = link->ifindex, .pin = link->pin, .tcx = tcx,
	};
	enum bpf_attach_type type = link->type;
	__u32 link_id = link->link_id, prog_id;
	struct xdp_device dev;
	int ret;

	a.prog_fd = -1;
	if (strscpy(name, link->upatch, sizeof(name)) < 0 ||
	    upatch_pin_path(dir, sizeof(dir), name, NULL) ||
	    upatch_link_pin(pin, sizeof(pin), dir, a.pin)) {
		ret = -ENAMETOOLONG;
	} else {
		a.prog_fd = upatch_dev_prog_open(name, spec.kind, a.program,
						 &prog_id);
		ret = a.prog_fd < 0 ? a.prog_fd : link_unpin(name, pin);
	}
	if (ret) {
		pr_warn("%s: cannot move the link of %s on ifindex %u to its place in the chain: %s",
			attach_kind_name(spec.kind), name, a.ifindex,
			strerror(-ret));
		goto out;
	}
	tcx_members_remove(&tcx->members, link_id);
	ret = tcx_link_released(a.ifindex, type, link_id);
	if (!ret)
		ret = tcx_attach_one(&a, pin, &dev);
	if (ret)
		pr_warn("%s: cannot attach %s to ifindex %u again at its place in the chain, so it is detached there until a reconcile pass attaches it: %s",
			attach_kind_name(spec.kind), name, a.ifindex,
			device_attach_strerror(ret));
	else
		pr_audit("%s: %s moved to its place in the chain of %s (ifindex %u), which ran without the program in between",
			 attach_kind_name(spec.kind), name,
			 xdp_device_name(&dev), a.ifindex);
out:
	if (a.prog_fd >= 0)
		close(a.prog_fd);
	return ret;
}

/*
 * Each move puts one more link at its place, so a chain is in order
 * after as many moves as it has links out of place.
 */
static void tcx_chain_arrange(struct tcx_links *tcx,
			      const struct tcx_chain_id *id)
{
	const struct tcx_member *misplaced[TCX_CHAIN_ROOM];
	struct tcx_chain chain;
	__u32 moved, nr;
	int ret = 0;

	for (moved = 0; !ret && moved < TCX_CHAIN_ROOM; moved++) {
		ret = tcx_chain_read(id->ifindex, id->type, &chain);
		if (ret == -ENODEV)
			return;
		if (!ret)
			ret = tcx_chain_misplaced(&chain, &tcx->members,
						  misplaced, &nr);
		if (!ret && (!nr || tcx_link_move(tcx, misplaced[0])))
			return;
	}
	pr_warn("tcx: cannot put the chain of ifindex %u in order: %s",
		id->ifindex, !ret ? "other links keep changing it" :
		ret == -ELOOP ? "the signed tcx orders form a cycle" :
		strerror(-ret));
}

/*
 * Puts the tcx links of the loaded upatches in the order the upatches
 * signed, chain by chain, from the pins and archives as they are. A link
 * that joins or leaves a chain can change the place of the others, so
 * this follows whatever attached or removed one, under the register
 * lock. A chain that stays out of order shows in status, and the next
 * reconcile pass tries again.
 */
void upatch_tcx_arrange(void)
{
	struct tcx_links tcx = {};
	struct tcx_chain_ids ids;
	__u32 i;
	int ret;

	ret = tcx_links_read(&tcx);
	if (!ret)
		ret = tcx_members_chains(&tcx.members, &ids);
	if (ret) {
		/* tcx_links_read() has said which archive changed. */
		if (ret != -ESTALE)
			pr_warn("tcx: cannot put the chains in order: %s",
				strerror(-ret));
		tcx_links_free(&tcx);
		return;
	}
	for (i = 0; i < ids.nr; i++)
		tcx_chain_arrange(&tcx, &ids.list[i]);
	tcx_chain_ids_free(&ids);
	tcx_links_free(&tcx);
}

static int stop_at_first(const struct tcx_member *link, void *ctx)
{
	return 1;
}

/* Whether a chain has a link out of place, or cannot be told to have none. */
static bool tcx_chains_misordered(void)
{
	char stale[UPATCH_NAME_MAX + 1];
	struct tcx_members members;
	int ret;

	ret = upatch_tcx_members(&members, stale);
	if (!ret)
		ret = tcx_members_misplaced(&members, stop_at_first, NULL);
	tcx_members_free(&members);
	return ret != 0;
}

static int device_attach_one(const struct device_attach *a, const char *pin,
			     struct xdp_device *dev)
{
	if (kind_is_tcx(a->spec->kind))
		return tcx_attach_one(a, pin, dev);
	return xdp_attach_one(a->prog_fd, a->spec, a->ifindex, pin, dev);
}

/* Whether a failed attach is the device having gone since a plan named it. */
static bool device_attach_gone(int err, const struct device_attach *a)
{
	if (kind_is_tcx(a->spec->kind))
		return err == -ENODEV;
	return xdp_attach_device_gone(err, a->ifindex);
}

/* What the kernel answers to a probe at an offset it does not take. */
#define KERNEL_ENOTSUPP	524

/*
 * The file is open and of the build by now, so a name that is missing is
 * the event source of a kernel without uprobe events.
 */
static int probe_open_err(int err)
{
	switch (err) {
	case -EINVAL:
	case -ENOEXEC:
	case -KERNEL_ENOTSUPP:
		return PROBE_ERR_REFUSED;
	case -ENOENT:
	case -ENOTDIR:
		return -EOPNOTSUPP;
	default:
		return err;
	}
}

static int probe_link_matches(int link_fd, const struct attach_probe *probe,
			      bool retprobe)
{
	struct bpf_link_info info = {};
	__u32 len = sizeof(info);

	if (bpf_link_get_info_by_fd(link_fd, &info, &len))
		return -errno;
	if (info.type != BPF_LINK_TYPE_PERF_EVENT ||
	    info.perf_event.type != (retprobe ? BPF_PERF_EVENT_URETPROBE :
						BPF_PERF_EVENT_UPROBE) ||
	    info.perf_event.uprobe.offset != probe->offset ||
	    info.perf_event.uprobe.cookie != probe->cookie ||
	    info.perf_event.uprobe.ref_ctr_offset)
		return -EXDEV;
	return 0;
}

/*
 * 0 with the link pinned for name, an enum probe_attach_err or a negative
 * errno. The event is opened on the descriptor whose build ID st has, so
 * the probe goes into that inode, whatever the path names by now, and the
 * pin is named for it. Unpinned, a closed link detaches.
 */
static int probe_attach_one(const char *name, int prog_fd, __u32 kind,
			    const struct attach_probe *probe,
			    const struct probe_status *st)
{
	struct upatch_probe_pin named = { .dev = st->file->dev, .ino = st->file->ino };
	bool retprobe = kind == UPATCH_ATTACH_URETPROBE_PLAN;
	int perf_fd, link_fd, ret;
	char pin[PATH_MAX];

	if (st->file->overlay)
		return PROBE_ERR_OVERLAY;
	ret = probe_site_fits(probe, st->file);
	if (ret)
		return ret;
	memcpy(named.id, st->id, sizeof(named.id));
	if (upatch_probe_link_pin(pin, sizeof(pin), name, &named))
		return -ENAMETOOLONG;
	perf_fd = perf_event_open_uprobe_fd(st->file->fd, probe->offset, retprobe);
	if (perf_fd < 0)
		return probe_open_err(perf_fd);
	link_fd = prog_attach_perf_event(prog_fd, perf_fd, probe->cookie);
	close(perf_fd);
	if (link_fd < 0)
		return link_fd;
	ret = probe_link_matches(link_fd, probe, retprobe);
	if (!ret)
		ret = obj_pin(link_fd, pin);
	close(link_fd);
	return ret;
}

/* Whether a file of the build did not take the link, which is an event. */
static bool probe_attach_refused(int err)
{
	return err == PROBE_ERR_SITE || err == PROBE_ERR_REFUSED ||
	       err == PROBE_ERR_OVERLAY;
}

/*
 * 0 for a refusal the plan leaves the link out for, kept for the eventlog,
 * and for any refusal at a boot restore, which keeps none: a restore that
 * failed on a file would fail init at every boot until root replaced the
 * file. What fails the caller otherwise: err, or the negative errno that
 * kept the refusal from being kept.
 */
static int probe_refusal_skipped(const char *label, const char *function,
				 const struct attach_probe *probe,
				 const struct device_plan *by, int err)
{
	bool refused = probe_attach_refused(err);

	if (by->refused && refused) {
		int ret = link_refusals_add_probe(by->refused, function, probe, err);

		if (ret)
			return ret;
	}
	if (refused && probe->skip_refused) {
		pr_warn("%s: skipping %s at offset 0x%x of %s: %s", label, function,
			probe->offset, probe->file, probe_attach_strerror(err));
		return 0;
	}
	if (refused && !by->refused) {
		pr_warn("%s: %s stays out of %s at offset 0x%x, and the next reconcile pass records the refusal: %s",
			label, function, probe->file, probe->offset,
			probe_attach_strerror(err));
		return 0;
	}
	pr_err("%s: cannot attach %s at offset 0x%x of %s: %s", label, function,
	       probe->offset, probe->file, probe_attach_strerror(err));
	return err;
}

/*
 * Attaches the links of the plan that put program into files, each pinned
 * for name. A link whose path names no file of its build is left out when
 * it says so and fails a load otherwise. A boot restore goes on without
 * it, since the file can have changed after the load and init is not to
 * fail for that: a reconcile pass attaches the link once a file of its
 * build is there. A link that a file of its build refuses is left out or
 * fails either of them, as the link says.
 */
static int attach_probe_links(const char *name, __u32 program, __u32 kind,
			      int prog_fd, const struct device_plan *by,
			      const struct upatch_probes *probes)
{
	const char *function = by->programs[program].name;
	const struct attach_plan *plan = by->plan;
	const char *label = attach_kind_name(kind);
	__u32 made = 0, left_out = 0, refused = 0, i;

	for (i = 0; i < plan->nr_probes; i++) {
		const struct attach_probe *probe = &plan->probes[i];
		const struct probe_status *st = &probes->status[i];
		int ret;

		if (probe->program != program)
			continue;
		if (!st->to_attach && st->state == UPATCH_LINK_SKIPPED) {
			left_out++;
			continue;
		}
		if (!st->to_attach && !by->refused) {
			pr_warn("%s: %s stays out of %s until a reconcile pass finds the build of its link there: %s",
				label, function, probe->file, st->reason);
			continue;
		}
		if (!st->to_attach) {
			pr_err("%s: %s cannot go into %s: %s", label, function,
			       probe->file, st->reason);
			return st->file_err;
		}
		ret = probe_attach_one(name, prog_fd, kind, probe, st);
		if (!ret) {
			made++;
			pr_info("%s: attached %s at offset 0x%x of %s", label, function,
				probe->offset, probe->file);
			continue;
		}
		ret = probe_refusal_skipped(label, function, probe, by, ret);
		if (ret)
			return ret;
		refused++;
	}
	if (left_out)
		pr_info("%s: left out %u %s of %s whose file is absent or of another build",
			label, left_out, left_out == 1 ? "link" : "links", function);
	if (!made && !refused)
		pr_info("%s: %s is in no file yet, as no path of its plan holds a file of the build that a link names",
			label, function);
	return 0;
}

static int unlink_probe_pin(const struct upatch_probe_pin *named, const char *pin,
			    void *ctx)
{
	unlink(pin);
	return 0;
}

/*
 * Attaches the links of the plan that name the program of a, each pinned
 * in dir. A device that is gone since the script read it is passed over:
 * it is in no plan the next run makes.
 */
static int attach_device_links(struct device_attach *a,
			       const struct device_plan *by, const char *dir,
			       __u32 *pinned)
{
	const char *prefix = attach_kind_name(a->spec->kind);
	const struct attach_plan *plan = by->plan;
	__u32 named = 0, i;

	for (i = 0; i < plan->nr_links; i++) {
		const struct attach_link *link = &plan->links[i];
		char pin[PATH_MAX + 32];
		struct xdp_device dev;
		int ret;

		if (link->program != a->program)
			continue;
		named++;
		if (*pinned == UINT32_MAX)
			return -EOVERFLOW;
		if (upatch_link_pin(pin, sizeof(pin), dir, *pinned))
			return -ENAMETOOLONG;
		a->ifindex = link->ifindex;
		a->pin = *pinned;
		ret = device_attach_one(a, pin, &dev);
		if (!ret) {
			(*pinned)++;
			pr_info("%s: attached %s (ifindex %u) at %s", prefix,
				xdp_device_name(&dev), link->ifindex, pin);
			continue;
		}
		if (device_attach_gone(ret, a)) {
			pr_warn("%s: skipping ifindex %u, a device that is gone",
				prefix, link->ifindex);
			continue;
		}
		if (by->refused && device_attach_refused(ret)) {
			int err = link_refusals_add(by->refused,
						    by->programs[a->program].name,
						    &dev, link->ifindex, ret);

			if (err)
				return err;
		}
		if (link->skip_refused && device_attach_refused(ret)) {
			pr_warn("%s: skipping %s (ifindex %u): %s", prefix,
				xdp_device_name(&dev), link->ifindex,
				device_attach_strerror(ret));
			continue;
		}
		pr_err("%s: cannot attach to %s (ifindex %u): %s", prefix,
		       xdp_device_name(&dev), link->ifindex,
		       device_attach_strerror(ret));
		return ret;
	}
	if (!named)
		pr_info("%s: the plan names no device for program %u yet",
			prefix, a->program);
	return 0;
}

/*
 * Serializers are pinned as programs for `upatch map`; the rest as links,
 * a device program by one link for each device the plan names for it, and
 * by none without a plan. A failure unpins what this call pinned: the
 * upatch is then neither archived nor measured, so none of its programs
 * may stay attached.
 */
static int attach_and_pin_progs(const struct prog_desc *progs,
				__u32 nr_progs, const char *name,
				const struct prog_spec *specs,
				const struct device_plan *by)
{
	char dir[PATH_MAX], serializers_dir[PATH_MAX + 16];
	int grant __cleanup(pin_grant_close) = -1;
	bool made_dir = false, made_serializers = false;
	__u32 i, attach_count = 0, attach_seen = 0;
	struct upatch_probes probes = {};
	char pin[PATH_MAX + 32];
	__u32 pinned_links = 0;
	bool has_device = false;
	bool *made = NULL;
	int test_fd = -1;
	int ret;

	if (nr_progs == 0) {
		pr_warn("upatch carries no programs to attach");
		return 0;
	}
	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	for (i = 0; i < nr_progs; i++)
		if (kind_is_planned(specs[i].kind))
			has_device = true;

	ret = mkdir_if_absent(BPFFS_UPATCHES_DIR, 0700, NULL);
	if (ret) {
		pr_err("upatch: cannot create %s: %s",
		       BPFFS_UPATCHES_DIR, strerror(-ret));
		return ret;
	}
	if (strsprintf(serializers_dir, sizeof(serializers_dir),
		       "%s/serializers", dir) < 0)
		return -ENAMETOOLONG;
	made = xcalloc(nr_progs, sizeof(*made));
	if (!made)
		return -ENOMEM;
	ret = mkdir_if_absent(dir, 0700, &made_dir);
	if (ret) {
		pr_err("upatch: cannot create %s: %s",
		       dir, strerror(-ret));
		goto out;
	}
	grant = pin_grant_open(name);
	if (grant < 0) {
		ret = grant;
		goto out;
	}
	count_attach_progs(specs, nr_progs, &attach_count);
	if (by->plan && by->plan->nr_probes) {
		struct probe_pins none = {};

		/* A load starts without a pin, so each link is to attach or to leave out. */
		ret = upatch_probes_compare(by->root_fd, by->plan, specs, &none, &probes);
		if (ret)
			goto out;
	}

	for (i = 0; i < nr_progs; i++) {
		int inner_fd = progs[i].prog_fd;
		const struct prog_spec *spec = &specs[i];
		const char *kind;
		int link_fd;

		if (inner_fd <= 0) {
			pr_err("upatch: loader produced no fd for prog %u",
			       i);
			ret = -EINVAL;
			goto out;
		}
		ret = prog_pin_path(pin, sizeof(pin), dir, serializers_dir,
				    spec, attach_count, attach_seen);
		if (ret)
			goto out;
		if (spec->role == UPATCH_PROG_ROLE_SERIALIZER) {
			ret = mkdir_if_absent(serializers_dir, 0700,
					      &made_serializers);
			if (ret) {
				pr_err("upatch: cannot create %s: %s",
				       serializers_dir, strerror(-ret));
				goto out;
			}
			ret = obj_repin(inner_fd, pin);
			if (ret) {
				pr_err("upatch: cannot pin serializer %s: %s",
				       pin, strerror(-ret));
				goto out;
			}
			made[i] = true;
			pr_info("upatch load: serializer program %u pinned at %s",
				i, pin);
			continue;
		}
		if (spec->role == UPATCH_PROG_ROLE_TEST_RUN) {
			test_fd = inner_fd;
			ret = obj_repin(inner_fd, pin);
			if (ret) {
				pr_err("upatch: cannot pin test-run program %s: %s",
				       pin, strerror(-ret));
				goto out;
			}
			made[i] = true;
			pr_info("upatch load: test-run program %u pinned at %s",
				i, pin);
			continue;
		}
		attach_seen++;
		if (kind_is_device(spec->kind)) {
			struct device_attach a = {
				.upatch = name, .program = i, .spec = spec,
				.prog_fd = inner_fd, .tcx = by->tcx,
			};

			ret = pin_device_prog(inner_fd, name, spec->kind, i);
			if (ret)
				goto out;
			made[i] = true;
			if (!by->plan)
				continue;
			ret = attach_device_links(&a, by, dir, &pinned_links);
			if (ret)
				goto out;
			continue;
		}
		if (kind_is_uprobe_plan(spec->kind)) {
			ret = pin_device_prog(inner_fd, name, spec->kind, i);
			if (ret)
				goto out;
			made[i] = true;
			if (!by->plan)
				continue;
			ret = attach_probe_links(name, i, spec->kind, inner_fd, by,
						 &probes);
			if (ret)
				goto out;
			continue;
		}
		if (has_device) {
			if (pinned_links == UINT32_MAX) {
				ret = -EOVERFLOW;
				goto out;
			}
			ret = upatch_link_pin(pin, sizeof(pin), dir,
					      pinned_links);
			if (ret)
				goto out;
		}

		link_fd = prog_attach_for_spec(inner_fd, spec);
		if (link_fd < 0) {
			if (kind_has_uprobe_target(spec->kind))
				pr_err("upatch: cannot attach program %u (%s %s:%s): %s",
				       i, attach_kind_name(spec->kind),
				       spec->uprobe_path, spec->target,
				       strerror(-link_fd));
			else if (kind_is_kprobe_multi(spec->kind))
				pr_err("upatch: cannot attach program %u (%s, %u symbols): %s",
				       i, attach_kind_name(spec->kind),
				       spec->nr_kprobe_syms, strerror(-link_fd));
			else if (spec->target[0])
				pr_err("upatch: cannot attach program %u (%s %s): %s",
				       i, attach_kind_name(spec->kind),
				       spec->target, strerror(-link_fd));
			else
				pr_err("upatch: cannot attach program %u (%s): %s",
				       i, attach_kind_name(spec->kind),
				       strerror(-link_fd));
			ret = link_fd;
			goto out;
		}
		/* Unpinned, a closed link detaches. */
		ret = link_matches_spec(link_fd, spec, 0);
		if (ret) {
			if (kind_is_kprobe_multi(spec->kind))
				pr_err("upatch: program %u (%s, %u symbols) is not linked at the site the metadata names: %s",
				       i, attach_kind_name(spec->kind),
				       spec->nr_kprobe_syms, strerror(-ret));
			else
				pr_err("upatch: program %u (%s %s) is not linked at the site the metadata names: %s",
				       i, attach_kind_name(spec->kind),
				       spec->target, strerror(-ret));
			close(link_fd);
			goto out;
		}
		kind = link_kind_name(spec, link_fd);
		ret = obj_pin(link_fd, pin);
		close(link_fd);
		if (ret) {
			pr_err("upatch: cannot pin %s: %s",
			       pin, strerror(-ret));
			goto out;
		}
		made[i] = true;
		if (has_device)
			pinned_links++;
		pr_info("upatch load: program %u (%s) pinned at %s",
			i, kind, pin);
	}
	if (test_fd >= 0) {
		__u64 init_ctx[2] = {};
		__u32 retval = 0;

		/* A zero context is the load-time arena initialization call. */
		ret = prog_test_run(test_fd, init_ctx, sizeof(init_ctx),
				    &retval);
		if (ret || (__s32)retval < 0) {
			pr_err("initialize test-run arena: %s",
			       ret ? strerror(-ret) : strerror(-(__s32)retval));
			if (!ret)
				ret = (__s32)retval;
			goto out;
		}
	}
out:
	upatch_probes_free(&probes);
	if (ret) {
		while (pinned_links) {
			pinned_links--;
			if (!upatch_link_pin(pin, sizeof(pin), dir,
					     pinned_links))
				unlink(pin);
		}
		if (by->plan && by->plan->nr_probes)
			upatch_each_probe_link(name, unlink_probe_pin, NULL);
		attach_seen = 0;
		for (i = 0; i < nr_progs; i++) {
			if (made[i] && kind_is_planned(specs[i].kind) &&
			    !upatch_dev_prog_pin(pin, sizeof(pin), name,
						 specs[i].kind, i))
				unlink(pin);
			if (made[i] &&
			    !(has_device && specs[i].role == UPATCH_PROG_ROLE_ATTACH) &&
			    !prog_pin_path(pin, sizeof(pin), dir,
					   serializers_dir, &specs[i],
					   attach_count, attach_seen))
				unlink(pin);
			if (specs[i].role == UPATCH_PROG_ROLE_ATTACH)
				attach_seen++;
		}
		if (made_serializers)
			rmdir(serializers_dir);
		if (made_dir)
			rmdir(dir);
	}
	xfree(made, nr_progs * sizeof(*made));
	return ret;
}

/*
 * bpffs reserves dots in path components, so libbpf's .bss, .data and
 * .rodata get no pin, and the obs_i_ maps are private to their upatch.
 */
static bool map_name_pinned(const char *name)
{
	return name[0] && !strchr(name, '.') && !str_has_prefix(name, "obs_i_");
}

/*
 * Best effort: the upatch is loaded, so a map that cannot be pinned is
 * logged and left unobservable until the next load.
 */
static int pin_upatch_maps(const struct map_desc *maps,
			   __u32 nr_maps, __u32 shared_policy_map_idx,
			   __u32 shared_socket_policy_map_idx,
			   const char *name)
{
	char dir[PATH_MAX], maps_dir[PATH_MAX + 8];
	char pin[PATH_MAX + 32];
	__u32 i;
	int ret;

	if (nr_maps == 0)
		return 0;
	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	if (strsprintf(maps_dir, sizeof(maps_dir), "%s/maps", dir) < 0)
		return -ENAMETOOLONG;
	ret = mkdir_if_absent(maps_dir, 0700, NULL);
	if (ret) {
		pr_warn("upatch maps: mkdir %s: %s (continuing without map pins)",
			maps_dir, strerror(-ret));
		return 0;
	}
	for (i = 0; i < nr_maps; i++) {
		const struct map_desc *md = &maps[i];
		struct bpf_map_info info = {};
		__u32 info_len = sizeof(info);
		struct stat st;
		int err;

		if (i == shared_policy_map_idx ||
		    i == shared_socket_policy_map_idx || md->map_fd <= 0)
			continue;
		err = bpf_map_get_info_by_fd(md->map_fd, &info, &info_len);
		if (err) {
			pr_warn("upatch load: map %u info: %s",
				i, strerror(errno));
			continue;
		}
		if (!map_name_pinned(info.name))
			continue;
		if (strsprintf(pin, sizeof(pin), "%s/%s", maps_dir,
			       info.name) < 0)
			continue;
		if (stat(pin, &st) == 0)
			continue;	/* already pinned (idempotent) */
		if (obj_pin(md->map_fd, pin) != 0) {
			pr_warn("upatch load: pin %s: %s", pin,
				strerror(errno));
			continue;
		}
		pr_info("upatch load: map %u (%s) pinned at %s",
			i, info.name, pin);
	}
	return 0;
}

static int open_shared_policy_map(const char *pin, __u32 type,
				  __u32 value_size, __u32 map_flags)
{
	struct bpf_map_info info = {};
	__u32 info_len = sizeof(info);
	int fd, ret;

	fd = bpf_obj_get(pin);
	if (fd < 0)
		return -errno;
	ret = bpf_map_get_info_by_fd(fd, &info, &info_len);
	if (ret) {
		ret = -errno;
		goto err;
	}
	if (info.type != type || info.key_size != sizeof(__s32) ||
	    info.value_size != value_size || info.map_flags != map_flags) {
		ret = -EINVAL;
		goto err;
	}
	if (fd == 0) {
		int copy_fd = fcntl(fd, F_DUPFD_CLOEXEC, 3);

		if (copy_fd < 0) {
			ret = -errno;
			goto err;
		}
		close(fd);
		fd = copy_fd;
	}
	return fd;
err:
	close(fd);
	return ret;
}

static int remove_pin_dir(const char *name);

/*
 * A load that cannot write a record on its pin directory is taken out
 * here: pins without their payload are ones no record covers, which the
 * next upatch command would take out after this load's own record.
 */
static int pin_record_failed(const char *name, const char *what, int err)
{
	pr_err("upatch: cannot record the %s of %s: %s; undoing the load",
	       what, name, strerror(-err));
	if (remove_pin_dir(name))
		pr_err("upatch: %s could not be undone; the next upatch command takes it out",
		       name);
	return err;
}

/* On the pin directory, unforgeable behind bpf2's xattr guard. */
static int set_pin_record(const char *name, const char *xattr,
			  const void *value, size_t len, const char *what)
{
	char dir[PATH_MAX];

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return pin_record_failed(name, what, -ENAMETOOLONG);
	if (setxattr(dir, xattr, value, len, 0))
		return pin_record_failed(name, what, -errno);
	return 0;
}

/*
 * The file each uprobe program probes, in program order: the inode
 * prepare_uprobe_targets() checked, which the links keep, so that status
 * can tell when the path names another.
 */
static int set_pin_probed(const char *name, const struct prog_spec *specs,
			  __u32 nr_progs)
{
	struct upatch_probed *probed;
	size_t nr_probed = 0;
	int ret = 0;
	__u32 i;

	probed = xcalloc(nr_progs, sizeof(*probed));
	if (!probed)
		return pin_record_failed(name, "probed files", -ENOMEM);
	for (i = 0; i < nr_progs; i++) {
		if (!kind_has_uprobe_target(specs[i].kind))
			continue;
		probed[nr_probed].dev = specs[i].target_stat.st_dev;
		probed[nr_probed].ino = specs[i].target_stat.st_ino;
		nr_probed++;
	}
	if (nr_probed)
		ret = set_pin_record(name, XATTR_PROBED, probed,
				     nr_probed * sizeof(*probed),
				     "probed files");
	xfree(probed, size_mul(nr_progs, sizeof(*probed)));
	return ret;
}

/*
 * The signed path of the first uprobe or uretprobe program, which the
 * location names when that program is behind the first link: the kernel
 * knows the file by the descriptor perf_event_open_uprobe() named.
 */
static int set_pin_uprobe_path(const char *name, const struct prog_spec *specs,
			       __u32 nr_progs)
{
	__u32 i;

	for (i = 0; i < nr_progs; i++) {
		if (kind_is_uprobe_single(specs[i].kind))
			return set_pin_record(name, XATTR_UPROBE_PATH,
					      specs[i].uprobe_path,
					      strlen(specs[i].uprobe_path),
					      "uprobe path");
	}
	return 0;
}

/*
 * The value `upatch unload` checks and every undo pass compares with the
 * records.
 */
static int set_pin_payload(const char *name, const __u8 payload[32])
{
	return set_pin_record(name, XATTR_PAYLOAD, payload, 32, "payload");
}

/* Resolve the kernel BPF keyring and compare it with the frozen record. */
static int trust_anchor_keyring(key_serial_t *keyring, key_serial_t *serial,
				struct op_report *rep)
{
	struct identity id;
	key_serial_t ring;
	int ret;

	ret = identity_read(&id);
	if (ret) {
		pr_err("upatch: no trust anchor frozen this boot: %s (run `shirudo init`)",
		       strerror(-ret));
		rep_fail(rep, "pre_flight", "keyring_missing", -ret,
			 "no trust anchor frozen this boot");
		return -1;
	}
	ring = keyring_bpf_serial();
	if (id.keyring_type != SIG_KEYRING_BPF ||
	    ring <= 0 || ring != id.keyring_serial) {
		pr_err("upatch: the kernel BPF keyring differs from the frozen anchor");
		rep_fail(rep, "pre_flight", "tampered", 0,
			 "BPF keyring is not the frozen anchor");
		return -1;
	}
	*keyring = KEY_SPEC_BPF_KEYRING;
	*serial = ring;
	return 0;
}

/*
 * The loader hands the programs and maps it created over to the caller,
 * whose pins keep them once attached; boot restore applies every archived
 * upatch in one process.
 */
static void close_loader_fds(const struct loader_ctx *cx,
			     __u32 nr_maps, __u32 nr_progs)
{
	const struct prog_desc *pd = loader_progs(cx, nr_maps);
	__u32 i;

	for (i = 0; i < nr_maps; i++) {
		if (cx->maps[i].map_fd > 0)
			close(cx->maps[i].map_fd);
	}
	for (i = 0; i < nr_progs; i++) {
		if (pd[i].prog_fd > 0)
			close(pd[i].prog_fd);
	}
}

/*
 * A load names the paths that hold no file. A pass does not: a plan lists
 * the paths a file has on any node.
 */
static void plan_labels_set(const char *upatch, const struct attach_plan *plan,
			    int root_fd, bool name_absent)
{
	struct policy_labeled labeled;
	struct policy_label label;
	__u32 i, next;
	int ret;

	for (i = 0; i < plan->nr_labels; i = next) {
		next = attach_plan_label(plan, i, &label);
		ret = policy_label_set(root_fd, &label, &labeled);
		if (labeled.changed)
			pr_audit("upatch: %s labeled %u %s at %s with the policy bits 0x%llx",
				 upatch, labeled.changed,
				 labeled.changed == 1 ? "file" : "files", label.path,
				 label.bits);
		if (ret == -ENOENT || ret == -ENOTDIR || (!ret && !labeled.files)) {
			if (name_absent)
				pr_warn("upatch: %s labels no file at %s", upatch,
					label.path);
		} else if (ret) {
			pr_warn("upatch: cannot label %s for %s: %s", label.path,
				upatch, strerror(-ret));
		}
	}
}

/* What the steps of upatch_apply() share. */
struct signed_load {
	const struct upatch	*u;
	const char		*label;
	struct op_report	*rep;		/* NULL for boot restore */
	bool			verify_only;
	int			root_fd;	/* open_in_root() of its signed paths */
	struct upatch_target_err *target_err;	/* boot restore's, or NULL */
	char			upatch_name[UPATCH_NAME_MAX + 1];
	key_serial_t		keyring;
	key_serial_t		serial;
	struct prog_spec	*prog_specs;
	struct attach_upatch_script script;	/* without sources when u has none */
	struct attach_plan	plan;
	bool			planned;
	struct tcx_links	tcx;
	struct link_refusals	*refused;	/* NULL for boot restore */
	char			*vlog;		/* shared PROG_LOAD / TEST_RUN log_buf */
	int			map_fd;
	int			prog_fd;
	struct loader_ctx	*cx;
	size_t			ctx_sz;
	int			policy_map_fd;
	int			socket_policy_map_fd;
	__u32			shared_policy_map_idx;
	__u32			shared_socket_policy_map_idx;
	__u32			retval;
};

/*
 * verify_only loads the signed loader purely to make the kernel
 * verify its CMS signature (the unload-directive authorization
 * gate) -- so it deliberately accepts an UNLOAD directive and
 * stops before TEST_RUN/attach.
 */
static int refuse_unload_directive(const struct signed_load *sl)
{
	if (!sl->verify_only && upatch_is_unload(sl->u)) {
		pr_err("upatch load: %s is an unload directive; use `shirudo upatch unload`",
		       sl->label);
		rep_fail(sl->rep, "parse", "parser_rejected", 0,
			 "is an UNLOAD directive");
		return 1;
	}
	return 0;
}

/*
 * The pin directory, the archive and unload share the raw name. Boot
 * restore reaches here without the command-level check, so validate it
 * again.
 */
static int upatch_signed_name_check(struct signed_load *sl)
{
	struct op_report *rep = sl->rep;

	upatch_header_name(sl->u, sl->upatch_name);
	if (!upatch_name_valid(sl->upatch_name)) {
		pr_err("upatch: refusing unsafe upatch name '%s'",
		       sl->upatch_name);
		rep_fail(rep, "parse", "parser_rejected", 0,
			 "unsafe upatch name");
		return 1;
	}
	/* The header's copy of the name is what everything else reads. */
	if (!upatch_name_signed(sl->u)) {
		pr_err("upatch: the name of '%s' is not signature-covered or differs from the signed one; rebuild the artifact",
		       sl->upatch_name);
		rep_fail(rep, "parse", "parser_rejected", 0,
			 "name not signed");
		return 1;
	}
	return 0;
}

/*
 * The signature authorises the load, but payload_sha256 is what the pin
 * xattr, the register event and the unload match record, so a header
 * value that is not SHA-256(insns || data) is refused even when signed.
 */
static int upatch_payload_check(const struct signed_load *sl)
{
	__u8 content_digest[UPATCH_PAYLOAD_HASH_LEN];
	struct op_report *rep = sl->rep;
	const struct upatch *u = sl->u;
	int err;

	err = upatch_payload_digest(u, content_digest);
	if (err) {
		pr_err("upatch: cannot hash the payload of '%s': %s",
		       sl->upatch_name, strerror(-err));
		rep_fail(rep, "parse", "unknown", -err,
			 "payload hash failed");
		return 1;
	}
	if (memneq_explicit(content_digest, u->hdr.payload_sha256,
			    sizeof(content_digest))) {
		pr_err("upatch: payload_sha256 does not match signed content (insns || data); refusing");
		rep_fail(rep, "parse", "parser_rejected", 0,
			 "payload_sha256 mismatch");
		return 1;
	}
	return 0;
}

/* A path too long for the note leaves it empty: no target is named. */
static void target_err_note(struct upatch_target_err *target, const char *path,
			    int err)
{
	if (target && strscpy(target->path, path, sizeof(target->path)) >= 0)
		target->err = err;
}

/*
 * A plan is all that puts a device program on a device and a uprobe program
 * without a binary into a file, and it names the program by the function
 * the script section has at the program's index.
 */
static int upatch_script_prepare(struct signed_load *sl)
{
	struct op_report *rep = sl->rep;
	const struct upatch *u = sl->u;
	__u32 i;
	int ret;

	if (upatch_has_attach_script(u)) {
		ret = attach_script_open(u, sl->prog_specs, u->hdr.nr_progs,
					 &sl->script);
		if (!ret)
			return 0;
		pr_err("upatch: the attach script section of %s does not fit its program table: %s",
		       sl->upatch_name, strerror(-ret));
		rep_fail(rep, "parse", ret == -ENOMEM ? "unknown" :
			 "parser_rejected", -ret, "invalid attach script section");
		return 1;
	}
	for (i = 0; i < u->hdr.nr_progs; i++) {
		__u32 kind = sl->prog_specs[i].kind;

		if (!kind_is_planned(kind))
			continue;
		pr_err("upatch: %s has no attach script to say which %s its %s program goes %s; rebuild the artifact",
		       sl->upatch_name, kind_is_device(kind) ? "devices" : "files",
		       device_kind_label(kind), kind_is_device(kind) ? "on" : "into");
		rep_fail(rep, "parse", "parser_rejected", 0,
			 kind_is_device(kind) ? "device program without an attach script" :
			 "uprobe program without a binary and without an attach script");
		return 1;
	}
	return 0;
}

/*
 * The attach metadata is signed with the data, which the kernel has
 * not verified yet at this point: parsing it strictly here keeps a
 * malformed artifact from the keyring, the load that follows keeps
 * a forged one from the sites it names. Every uprobe target is bound
 * to its recorded GNU build ID before any BPF program loads, and the
 * open target fds stay live through link creation to prevent
 * pathname replacement races.
 */
static int upatch_attach_prepare(struct signed_load *sl)
{
	struct op_report *rep = sl->rep;
	const struct upatch *u = sl->u;
	const char *failed = NULL;
	const void *attach;
	__u32 attach_len;
	int ret;

	if (sl->verify_only)
		return 0;
	attach = upatch_signed_attach(u, &attach_len);
	if (!attach) {
		pr_err("upatch: the attach metadata of '%s' is not signature-covered; rebuild the artifact",
		       sl->upatch_name);
		rep_fail(rep, "parse", "parser_rejected", 0,
			 "attach metadata not signed");
		return 1;
	}
	ret = prog_specs_parse(attach, attach_len, u->hdr.nr_maps,
			       u->hdr.nr_progs, &sl->prog_specs);
	if (ret) {
		pr_err("upatch program metadata rejected: %s",
		       strerror(-ret));
		rep_fail(rep, "parse", "parser_rejected", -ret,
			 "invalid program attach metadata");
		return 1;
	}
	ret = prepare_uprobe_targets(sl->prog_specs, u->hdr.nr_progs,
				     sl->root_fd, &failed);
	if (ret) {
		const char *cat = cat_from_target_errno(-ret);

		pr_err("upatch: uprobe target verification failed (%s): %s",
		       cat, strerror(-ret));
		rep_fail(rep, "target_verify", cat, -ret,
			 "uprobe target verification failed");
		target_err_note(sl->target_err, failed, -ret);
		return 1;
	}
	return upatch_script_prepare(sl);
}

/* Called right after the bpf() call that failed, whose errno it reads. */
static int loader_map_failed(struct op_report *rep, const char *what,
			     const char *msg)
{
	int err = errno;

	pr_err("%s: %s", what, strerror(err));
	rep_fail(rep, "signed_loader_load", cat_from_load_errno(err),
		 err, msg);
	return 1;
}

/*
 * The metadata map is exclusive to the loader by the digest of its
 * instructions alone, which the verifier enforces; payload_sha256
 * covers insns || data.
 */
static int loader_map_prepare(struct signed_load *sl)
{
	__u8 loader_digest[UPATCH_PAYLOAD_HASH_LEN];
	struct op_report *rep = sl->rep;
	const struct upatch *u = sl->u;

	if (sha256_buffer(upatch_loader(u), u->hdr.loader_insns_len,
			  loader_digest)) {
		pr_err("upatch: __loader.map: cannot hash the loader");
		rep_fail(rep, "signed_loader_load", "unknown", EIO,
			 "loader digest failed");
		return 1;
	}
	sl->map_fd = loader_map_create(u->hdr.data_len, loader_digest,
				       sizeof(loader_digest));
	if (sl->map_fd < 0)
		return loader_map_failed(rep, "__loader.map create",
					 "__loader.map create failed");
	if (loader_map_update(sl->map_fd, upatch_data(u), u->hdr.data_len))
		return loader_map_failed(rep, "__loader.map update",
					 "__loader.map update failed");
	/* The kernel refuses a signed load whose bound map is not frozen. */
	if (loader_map_freeze(sl->map_fd))
		return loader_map_failed(rep, "__loader.map freeze",
					 "__loader.map freeze failed");
	return 0;
}

static int loader_prog_load(struct signed_load *sl)
{
	char prog_name[BPF_OBJ_NAME_LEN];
	struct op_report *rep = sl->rep;
	const struct upatch *u = sl->u;
	const struct bpf_insn *insns;
	char *vlog = sl->vlog;
	size_t insn_cnt;
	const void *sig;

	insns = upatch_loader(u);
	sig   = upatch_signature(u);
	if (cms_check_signers(sig, u->hdr.signature_len)) {
		pr_err("upatch: unreadable CMS signer information");
		rep_fail(rep, "signed_loader_load", "parser_rejected", EBADMSG,
			 "invalid CMS signature envelope");
		return 1;
	}
	insn_cnt = u->hdr.loader_insns_len / sizeof(struct bpf_insn);

	upatch_prog_name(u, prog_name, sizeof(prog_name));

	/*
	 * The kernel attests the metadata itself; the loader carries no
	 * self-check.
	 */
	vlog[0] = '\0';
	sl->prog_fd = prog_load_signed(insns, insn_cnt, prog_name,
				       sig, u->hdr.signature_len,
				       (__s32)sl->keyring, sl->map_fd,
				       vlog, VERIFIER_LOG_MAX);
	if (sl->prog_fd < 0) {
		int e = errno;

		pr_err("upatch: BPF_PROG_LOAD of the signed loader failed: %s",
		       strerror(e));
		if (vlog[0])
			fprintf(stderr, "upatch: verifier log of the signed loader:\n%s\n",
				vlog);
		rep_fail(rep, "signed_loader_load", cat_from_load_errno(e), e,
			 "BPF_PROG_LOAD of signed loader failed");
		report_set_log(rep, vlog);
		return 1;
	}

	pr_info("%s: signed loader accepted, keyring %d, %zu instructions",
		sl->verify_only ? "upatch unload" : "upatch load",
		(int)sl->serial, insn_cnt);
	return 0;
}

/*
 * The loader creates the programs and maps from kernel context but
 * cannot attach or pin: gen_loader emits no link-create and
 * bpf_sys_bpf() cannot BPF_OBJ_PIN. Its descriptors trail the context,
 * sized from the header's counts.
 */
static int loader_ctx_alloc(struct signed_load *sl)
{
	struct op_report *rep = sl->rep;
	const struct upatch *u = sl->u;
	size_t ctx_sz, prog_desc_off;
	struct loader_ctx *cx;

	prog_desc_off = size_add(sizeof(struct loader_ctx),
				 size_mul(u->hdr.nr_maps,
					  sizeof(struct map_desc)));
	/*
	 * The loader's max_ctx_offset can exceed the descriptor tail, and
	 * TEST_RUN rejects a smaller ctx_size_in, so pad generously.
	 */
	ctx_sz = size_add(size_add(prog_desc_off,
				   size_mul(u->hdr.nr_progs,
					    sizeof(struct prog_desc))),
			  1024);
	/* TEST_RUN takes no larger a context for a syscall program. */
	if (ctx_sz > UINT16_MAX) {
		pr_err("upatch: %u maps and %u programs do not fit the loader context",
		       u->hdr.nr_maps, u->hdr.nr_progs);
		rep_fail(rep, "payload_load", "unknown", E2BIG,
			 "loader context too large");
		return 1;
	}
	cx = xmalloc(ctx_sz);
	if (!cx) {
		pr_err("upatch: cannot allocate the loader context");
		rep_fail(rep, "payload_load", "unknown", ENOMEM,
			 "ctx alloc failed");
		return 1;
	}
	sl->vlog[0] = '\0';
	cx->sz = (__u32)ctx_sz;
	/*
	 * Keep inner verifier diagnostics enabled without bpftool's full
	 * accepted-program trace; the verbose mode can make valid payload
	 * loads fail with -ENOSPC when the log buffer fills.
	 */
	cx->log_level = 1;
	cx->log_size = VERIFIER_LOG_MAX;
	cx->log_buf = ptr_to_u64(sl->vlog);
	sl->cx = cx;
	sl->ctx_sz = ctx_sz;
	return 0;
}

static int loader_ctx_bind_policy_maps(struct signed_load *sl)
{
	int policy_map_fd, socket_policy_map_fd;
	struct op_report *rep = sl->rep;
	const struct upatch *u = sl->u;
	struct loader_ctx *cx = sl->cx;

	if (!upatch_shares_policy_maps(u))
		return 0;
	sl->shared_policy_map_idx = u->signed_policy_map_idx;
	sl->shared_socket_policy_map_idx = u->signed_socket_policy_map_idx;
	policy_map_fd =
		open_shared_policy_map(POLICY_PIN,
				       BPF_MAP_TYPE_TASK_STORAGE,
				       2 * sizeof(__u64),
				       BPF_F_NO_PREALLOC);
	if (policy_map_fd < 0) {
		pr_err("upatch load: open shirudo_task_policy: %s",
		       strerror(-policy_map_fd));
		rep_fail(rep, "payload_load", "unknown", -policy_map_fd,
			 "shirudo_task_policy binding failed");
		return 1;
	}
	socket_policy_map_fd =
		open_shared_policy_map(SOCKET_POLICY_PIN,
				       BPF_MAP_TYPE_SK_STORAGE, sizeof(__u64),
				       BPF_F_NO_PREALLOC | BPF_F_CLONE);
	if (socket_policy_map_fd < 0) {
		int err = -socket_policy_map_fd;

		pr_err("upatch load: open shirudo_sock_policy: %s",
		       strerror(err));
		rep_fail(rep, "payload_load", "unknown", err,
			 "shirudo_sock_policy binding failed");
		close(policy_map_fd);
		return 1;
	}
	cx->maps[sl->shared_policy_map_idx].map_fd = policy_map_fd;
	cx->maps[sl->shared_socket_policy_map_idx].map_fd =
		socket_policy_map_fd;
	sl->policy_map_fd = policy_map_fd;
	sl->socket_policy_map_fd = socket_policy_map_fd;
	return 0;
}

static int loader_run(struct signed_load *sl)
{
	struct op_report *rep = sl->rep;
	struct loader_ctx *cx = sl->cx;
	const struct upatch *u = sl->u;
	size_t ctx_sz = sl->ctx_sz;
	char *vlog = sl->vlog;
	__u32 retval = 0;
	int ret;

	ret = prog_test_run(sl->prog_fd, cx, (__u32)ctx_sz, &retval);
	if (ret) {
		int err = errno;

		pr_err("upatch: BPF_PROG_TEST_RUN of the signed loader failed: %s",
		       strerror(err));
		if (vlog[0])
			fprintf(stderr, "upatch: runtime log of the signed loader:\n%s\n",
				vlog);
		rep_fail(rep, "payload_load", "verifier_rejected", err,
			 "BPF_PROG_TEST_RUN failed");
		report_set_log(rep, vlog);
		return 1;
	}
	if ((__s32)retval < 0) {
		if (sl->policy_map_fd >= 0)
			close(sl->policy_map_fd);
		if (sl->socket_policy_map_fd >= 0)
			close(sl->socket_policy_map_fd);
		/*
		 * The loader closed what it made before it failed; the
		 * numbers left in the context name nothing of ours now.
		 */
		memset(cx->maps, 0, ctx_sz - sizeof(*cx));
		pr_err("upatch: the signed loader returned %d",
		       (__s32)retval);
		fprintf(stderr, "upatch: runtime log of the signed loader, %zu bytes, the first 4096:\n%.4096s\n",
			strnlen(vlog, VERIFIER_LOG_MAX), vlog);
		rep_fail(rep, "payload_load", "verifier_rejected",
			 -(__s32)retval, "inner loader returned error");
		if (rep)
			rep->loader_return = (__s32)retval;
		report_set_log(rep, vlog);
		return 1;
	}

	pr_info("upatch load: loader ran, %u map%s and %u program%s",
		u->hdr.nr_maps, u->hdr.nr_maps == 1 ? "" : "s",
		u->hdr.nr_progs, u->hdr.nr_progs == 1 ? "" : "s");
	sl->retval = retval;
	return 0;
}

/* The first usdt program's copy of the specs, NULL without one. */
static const struct prog_spec *usdt_specs_of(const struct prog_spec *specs, __u32 nr_progs)
{
	__u32 i;

	for (i = 0; i < nr_progs; i++)
		if (kind_is_usdt(specs[i].kind))
			return &specs[i];
	return NULL;
}

/* The loader's descriptor of the map the kernel names name, or -ENOENT. */
static int loader_map_by_name(const struct loader_ctx *cx, __u32 nr_maps, const char *name,
			      struct bpf_map_info *info)
{
	const struct map_desc *md = (const void *)(cx + 1);
	int found = -ENOENT;
	__u32 i;

	for (i = 0; i < nr_maps; i++) {
		struct bpf_map_info mi = {};
		__u32 len = sizeof(mi);

		if (md[i].map_fd <= 0 || bpf_map_get_info_by_fd(md[i].map_fd, &mi, &len) ||
		    strcmp(mi.name, name))
			continue;
		if (found >= 0)
			return -EINVAL;
		found = md[i].map_fd;
		*info = mi;
	}
	return found;
}

static int usdt_specs_write(int map_fd, const struct prog_spec *spec)
{
	__u8 value[USDT_BPF_SPEC_SIZE];
	__u32 i;
	int ret;

	for (i = 0; i < spec->nr_usdt_specs; i++) {
		ret = usdt_spec_encode(&spec->usdt_specs[i], value);
		if (ret)
			return ret;
		if (bpf_map_update_elem(map_fd, &i, value, BPF_ANY))
			return -errno;
	}
	return bpf_map_freeze(map_fd) ? -errno : 0;
}

/*
 * The signed specs of the usdt programs in libbpf's spec map, which the
 * signed loader created empty, before any program is attached. The
 * frozen map takes no other write, and the BPF programs none at all.
 */
static int usdt_specs_fill(const struct signed_load *sl)
{
	const struct prog_spec *spec = usdt_specs_of(sl->prog_specs, sl->u->hdr.nr_progs);
	struct bpf_map_info info = {};
	int map_fd;

	if (!spec)
		return 0;
	map_fd = loader_map_by_name(sl->cx, sl->u->hdr.nr_maps, USDT_SPECS_MAP_NAME, &info);
	if (map_fd < 0)
		return map_fd == -ENOENT ? -EINVAL : map_fd;
	if (info.type != BPF_MAP_TYPE_ARRAY || info.key_size != sizeof(__u32) ||
	    info.value_size != USDT_BPF_SPEC_SIZE || info.max_entries < spec->nr_usdt_specs ||
	    !(info.map_flags & BPF_F_RDONLY_PROG))
		return -EINVAL;
	return usdt_specs_write(map_fd, spec);
}

static int usdt_prepare(const struct signed_load *sl)
{
	int ret = usdt_specs_fill(sl);

	if (!ret)
		return 0;
	pr_err("upatch: the usdt spec map of '%s' cannot take its signed specs: %s",
	       sl->upatch_name, strerror(-ret));
	rep_fail(sl->rep, "link_create", "parser_rejected", -ret,
		 "usdt spec map does not fit its specs");
	return 1;
}

/*
 * The script runs once the kernel has verified the signature over the
 * data that holds it, and before the loader makes anything a failed
 * script would leave to undo. A load without a plan is refused. A boot
 * restore goes on without one: the upatch comes back with no device
 * links, status reports the script or the links that are missing, and
 * the next `shirudo upatch reconcile` runs the script again.
 */
static int upatch_attach_plan(struct signed_load *sl)
{
	struct op_report *rep = sl->rep;
	int ret;

	if (sl->verify_only || !sl->script.script.nr_sources)
		return 0;
	/* The devices a script reads are those of the caller's namespace. */
	ret = netns_initial();
	if (ret) {
		pr_err("upatch load: %s has an attach script, which runs in the initial network namespace alone: %s",
		       sl->upatch_name, strerror(-ret));
		rep_fail(rep, "attach_plan", cat_from_attach_err(ret), ret,
			 "not in the initial network namespace");
		return 1;
	}
	ret = attach_script_plan(sl->root_fd, &sl->script.script, sl->u,
				 rep ? ATTACH_REASON_LOAD : ATTACH_REASON_BOOT,
				 &sl->plan);
	if (!ret) {
		sl->planned = true;
		return 0;
	}
	if (!rep && ret == -EINVAL) {
		pr_warn("upatch restore: the attach script of %s failed, so it is restored without the links and map entries of a plan",
			sl->upatch_name);
		return 0;
	}
	pr_err("upatch load: the attach script of %s gave no plan",
	       sl->upatch_name);
	rep_fail(rep, "attach_plan", ret == -EINVAL ? "attach_script_failed" :
		 "unknown", ret, "the attach script gave no plan");
	return 1;
}

static __u32 plan_map_named(const struct attach_plan *plan, const char *name)
{
	__u32 i;

	for (i = 0; i < plan->nr_maps; i++) {
		if (!strcmp(plan->maps[i].name, name))
			break;
	}
	return i;
}

/*
 * Finds the maps of the plan among those the loader made, by the name
 * each is pinned under: the first of a name, which is the one
 * pin_upatch_maps() pins and a reconcile pass then opens.
 */
static int loader_plan_maps(const struct signed_load *sl,
			    struct plan_map *maps)
{
	const struct attach_plan *plan = &sl->plan;
	__u32 i, at;

	for (i = 0; i < plan->nr_maps; i++)
		maps[i].fd = -1;
	for (i = 0; i < sl->u->hdr.nr_maps; i++) {
		const struct map_desc *md = &sl->cx->maps[i];
		struct plan_map made;

		if (i == sl->shared_policy_map_idx ||
		    i == sl->shared_socket_policy_map_idx || md->map_fd <= 0 ||
		    plan_map_of_fd(md->map_fd, &made) ||
		    !map_name_pinned(made.name))
			continue;
		at = plan_map_named(plan, made.name);
		if (at < plan->nr_maps && maps[at].fd < 0)
			maps[at] = made;
	}
	for (i = 0; i < plan->nr_maps; i++) {
		if (maps[i].fd >= 0)
			continue;
		pr_err("attach plan: %s has no map %s that a plan can write",
		       sl->upatch_name, plan->maps[i].name);
		return -EINVAL;
	}
	return 0;
}

/*
 * The entries are in their maps before a program is attached, so a
 * program's first run finds them. Nothing is pinned yet, so a load that
 * stops here leaves nothing behind. A boot restore goes on as it does
 * without a plan.
 */
static int upatch_plan_maps(struct signed_load *sl)
{
	__u32 nr = sl->plan.nr_maps;
	struct plan_map *maps;
	int ret;

	if (!sl->planned || !nr)
		return 0;
	maps = xcalloc(nr, sizeof(*maps));
	ret = maps ? loader_plan_maps(sl, maps) : -ENOMEM;
	if (!ret)
		ret = plan_maps_write(sl->upatch_name, &sl->plan, maps);
	xfree(maps, (size_t)nr * sizeof(*maps));
	if (!ret)
		return 0;
	if (!sl->rep) {
		pr_warn("upatch restore: the maps of %s did not take the entries of its plan, so it is restored without the links and map entries of a plan",
			sl->upatch_name);
		sl->planned = false;
		return 0;
	}
	pr_err("upatch load: the maps of %s did not take the entries of its plan",
	       sl->upatch_name);
	rep_fail(sl->rep, "attach_plan", ret == -EINVAL ? "attach_script_failed" :
		 cat_from_attach_err(ret), ret,
		 "the maps did not take the entries of the plan");
	return 1;
}

static bool has_tcx_program(const struct prog_spec *specs, __u32 nr_progs)
{
	__u32 i;

	for (i = 0; i < nr_progs; i++) {
		if (kind_is_tcx(specs[i].kind))
			return true;
	}
	return false;
}

static int tcx_orders_failed(const struct signed_load *sl, int err)
{
	if (err == -ELOOP) {
		pr_err("upatch load: the tcx orders of %s and of the loaded upatches form a cycle, so no chain can keep them all",
		       sl->upatch_name);
		rep_fail(sl->rep, "attach_plan", "tcx_order_cycle", ELOOP,
			 "the signed tcx orders form a cycle");
	} else if (err == -ESTALE) {
		rep_fail(sl->rep, "attach_plan", "tampered", 0,
			 "archive of a loaded upatch differs from its payload");
	} else {
		pr_err("upatch load: cannot read the tcx orders of the loaded upatches: %s",
		       strerror(-err));
		rep_fail(sl->rep, "attach_plan", "unknown", err,
			 "cannot read the tcx orders of the loaded upatches");
	}
	return 1;
}

/*
 * The orders count once the kernel has verified the signature over
 * them, like the script. They are held against those of every loaded
 * upatch, on a device or not: a plan can put any two tcx programs of a
 * direction into one chain.
 */
static int upatch_tcx_orders_check(struct signed_load *sl)
{
	int ret;

	if (sl->verify_only ||
	    !has_tcx_program(sl->prog_specs, sl->u->hdr.nr_progs))
		return 0;
	ret = tcx_links_read(&sl->tcx);
	if (!ret)
		ret = tcx_members_add_upatch(&sl->tcx.members, sl->upatch_name,
					     sl->u, sl->prog_specs);
	if (!ret)
		ret = tcx_members_order(&sl->tcx.members);
	return ret ? tcx_orders_failed(sl, ret) : 0;
}

/*
 * Without a pinned link a program detaches when this one-shot CLI
 * exits.
 */
static int upatch_attach(struct signed_load *sl)
{
	struct device_plan by = {
		.plan		= sl->planned ? &sl->plan : NULL,
		.programs	= sl->script.script.programs,
		.refused	= sl->refused,
		.tcx		= &sl->tcx,
		.root_fd	= sl->root_fd,
	};
	int ret;

	ret = attach_and_pin_progs(loader_progs(sl->cx, sl->u->hdr.nr_maps),
				   sl->u->hdr.nr_progs, sl->upatch_name,
				   sl->prog_specs, &by);
	if (!ret)
		return 0;
	rep_fail(sl->rep, "link_create", cat_from_attach_err(ret),
		 -device_attach_errno(ret), "attach or pin failed");
	return 1;
}

/*
 * A link goes on the device that has the index of its plan when the link
 * is made, and root can have put another device there since the script
 * read the node: it stops the command, moves the device away and makes
 * one in its place. The script therefore runs once more after the links
 * are on, and the pins from first on lose each link that the second plan
 * does not name for its program, that no device here runs the program
 * by, or that reads as on the device of another link: root can have sent
 * its device away under the index of one that has the program. plan is
 * NULL for a second run that gave none, which confirms no link.
 */
static int unconfirmed_links_remove(const char *name,
				    const struct prog_spec *specs,
				    const struct attach_plan *plan,
				    const struct attach_pins *pins, __u32 first)
{
	int grant __cleanup(pin_grant_close) = -1;
	char dir[PATH_MAX], pin[PATH_MAX + 32];
	__u32 i;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	for (i = 0; i < pins->nr_links; i++) {
		const struct attach_pinned *pinned = &pins->links[i];

		if (pinned->pin < first)
			continue;
		if (plan && attach_pin_confirmed(plan, pins, i))
			continue;
		if (grant < 0)
			grant = pin_grant_open(name);
		if (grant < 0)
			return grant;
		if (upatch_link_pin(pin, sizeof(pin), dir, pinned->pin))
			return -ENAMETOOLONG;
		if (unlink(pin))
			return -errno;
		if (plan && pinned->ifindex &&
		    attach_plan_find(plan, pinned->program, pinned->ifindex))
			pr_audit("%s: %s detached link_%u again: a second link reads as on ifindex %u, and one of the two is on a device that left this network namespace",
				 attach_kind_name(specs[pinned->program].kind),
				 name, pinned->pin, pinned->ifindex);
		else if (pinned->ifindex)
			pr_audit("%s: %s detached from ifindex %u again, which the second run of its attach script does not name",
				 attach_kind_name(specs[pinned->program].kind),
				 name, pinned->ifindex);
		else
			pr_info("%s: removed %s, its device is gone from this network namespace",
				attach_kind_name(specs[pinned->program].kind),
				pin);
	}
	return 0;
}

/*
 * Runs the script again for the links from first on, as
 * unconfirmed_links_remove() says. *script_err is what the second run
 * returned, and second its plan when that is 0, for the caller to write
 * the map entries of and to free; 0, or the negative errno that kept a
 * link from being looked at or removed.
 */
static int device_links_confirm(const char *name,
				const struct attach_script *script,
				const struct upatch *u,
				enum attach_reason reason,
				const struct prog_spec *specs, __u32 first,
				struct attach_plan *second, int *script_err)
{
	struct attach_pins pins = {};
	__u32 next;
	int ret;

	*script_err = attach_script_plan(-1, script, u, reason, second);
	ret = upatch_device_pins(name, specs, u->hdr.nr_progs, &pins, &next);
	if (!ret)
		ret = unconfirmed_links_remove(name, specs,
					       *script_err ? NULL : second,
					       &pins, first);
	attach_pins_free(&pins);
	return ret;
}

/*
 * A load whose second plan is none has no device link left, and is
 * undone as one whose script gave no plan is refused. The second plan
 * is the plan from here on, and its map entries are written over those
 * of the first: a key that names a device by its index is as old as the
 * index of a link. A boot restore attaches before anything of root's
 * runs.
 */
static int upatch_attach_confirm(struct signed_load *sl)
{
	struct attach_plan second;
	int script_err, undone, ret;

	if (!sl->rep || !sl->planned || (!sl->plan.nr_links && !sl->plan.nr_maps))
		return 0;
	ret = device_links_confirm(sl->upatch_name, &sl->script.script, sl->u,
				   ATTACH_REASON_LOAD, sl->prog_specs, 0,
				   &second, &script_err);
	if (!script_err) {
		attach_plan_free(&sl->plan);
		sl->plan = second;
	}
	if (!ret && !script_err) {
		if (!upatch_plan_maps(sl))
			return 0;
	} else {
		pr_err("upatch load: a second run of the attach script of %s could not confirm its device links: %s; the load is undone",
		       sl->upatch_name, ret ? strerror(-ret) : "the script gave no plan");
		rep_fail(sl->rep, "attach_plan", script_err == -EINVAL ?
			 "attach_script_failed" : "unknown", script_err ? script_err : ret,
			 "cannot confirm the device links by a second run of the attach script");
	}
	undone = remove_pin_dir(sl->upatch_name);
	if (undone)
		pr_err("upatch load: the pins of %s could not be removed: %s",
		       sl->upatch_name, strerror(-undone));
	return 1;
}

static int signed_load_run(struct signed_load *sl)
{
	const struct upatch *u = sl->u;
	int ret;

	if (refuse_unload_directive(sl) ||
	    trust_anchor_keyring(&sl->keyring, &sl->serial, sl->rep) ||
	    upatch_signed_name_check(sl) || upatch_payload_check(sl) ||
	    upatch_attach_prepare(sl) || loader_map_prepare(sl) ||
	    loader_prog_load(sl) || upatch_attach_plan(sl) ||
	    upatch_tcx_orders_check(sl))
		return 1;
	if (sl->verify_only)
		return 0;
	if (loader_ctx_alloc(sl) || loader_ctx_bind_policy_maps(sl) ||
	    loader_run(sl) || usdt_prepare(sl) || upatch_plan_maps(sl) ||
	    upatch_attach(sl) ||
	    upatch_attach_confirm(sl))
		return 1;

	pin_upatch_maps(sl->cx->maps, u->hdr.nr_maps, sl->shared_policy_map_idx,
			sl->shared_socket_policy_map_idx, sl->upatch_name);

	/*
	 * After attach and pin, so the payload records a loaded upatch, and
	 * the probed files and the uprobe path before it, so that it records
	 * one whose files status can check and name.
	 */
	ret = set_pin_probed(sl->upatch_name, sl->prog_specs, u->hdr.nr_progs);
	if (!ret)
		ret = set_pin_uprobe_path(sl->upatch_name, sl->prog_specs,
					  u->hdr.nr_progs);
	if (!ret)
		ret = set_pin_payload(sl->upatch_name, u->hdr.payload_sha256);
	if (ret) {
		rep_fail(sl->rep, "link_create", "unknown", ret,
			 "cannot record the payload, the probed files or the uprobe path on the pin directory; the load was undone");
		return 1;
	}
	if (sl->planned)
		plan_labels_set(sl->upatch_name, &sl->plan, sl->root_fd, true);

	pr_audit("upatch load: %s loaded, %u program%s, keyring %d",
		 sl->upatch_name, u->hdr.nr_progs,
		 u->hdr.nr_progs == 1 ? "" : "s", (int)sl->serial);
	if (sl->rep)
		sl->rep->loader_return = (__s32)sl->retval;
	return 0;
}

static void signed_load_release(struct signed_load *sl)
{
	const struct upatch *u = sl->u;

	tcx_links_free(&sl->tcx);
	attach_plan_free(&sl->plan);
	attach_script_close(&sl->script);
	prog_specs_free(sl->prog_specs, u->hdr.nr_progs);
	xfree(sl->vlog, VERIFIER_LOG_MAX);
	if (sl->cx)
		close_loader_fds(sl->cx, u->hdr.nr_maps, u->hdr.nr_progs);
	xfree(sl->cx, sl->ctx_sz);
	if (sl->prog_fd >= 0)
		close(sl->prog_fd);
	if (sl->map_fd >= 0)
		close(sl->map_fd);
}

static int java_verify(const struct upatch *u, const char *label,
		       struct op_report *rep)
{
	int ret = java_upatch_verify(u);

	if (!ret)
		return 0;
	pr_err("upatch: %s: the Java upatch %s (%s)", label,
	       ret == -EKEYREJECTED ? "is not signed by an enrolled key" :
	       ret == -EBADMSG ? "is malformed or its payload digest differs" :
	       "cannot be verified", strerror(-ret));
	rep_fail(rep, "java_verify",
		 ret == -EKEYREJECTED ? "signature_rejected" :
		 ret == -EBADMSG ? "parser_rejected" : "unknown", -ret,
		 "Java upatch verification failed");
	return 1;
}

/*
 * A Java upatch has no loader for the kernel to verify: its signature
 * is checked here, against the keys the .bpf keyring holds, and a load
 * installs its jar, sealed, from the bytes checked.
 */
static int java_apply(const struct upatch *u, const char *label,
		      bool verify_only, struct op_report *rep)
{
	char name[UPATCH_NAME_MAX + 1];
	const void *jar;
	__u32 len;
	int ret;

	if (!verify_only && upatch_is_unload(u)) {
		pr_err("upatch load: %s is an unload directive; use `shirudo upatch unload`",
		       label);
		rep_fail(rep, "parse", "parser_rejected", 0,
			 "is an UNLOAD directive");
		return 1;
	}
	upatch_header_name(u, name);
	if (!upatch_name_valid(name)) {
		pr_err("upatch: %s: refusing unsafe upatch name '%s'", label,
		       name);
		rep_fail(rep, "parse", "parser_rejected", 0,
			 "unsafe upatch name");
		return 1;
	}
	if (java_verify(u, label, rep))
		return 1;
	if (verify_only)
		return 0;
	jar = upatch_signed_jar(u, &len);
	ret = java_agent_install(name, jar, len);
	if (ret) {
		pr_err("upatch load: cannot install the jar of %s: %s", name,
		       strerror(-ret));
		rep_fail(rep, "java_install", "unknown", -ret,
			 "cannot install the jar");
		return 1;
	}
	pr_audit("upatch load: %s installed, Java agent %u bytes", name, len);
	return 0;
}

/* Shared by `upatch load` and boot restore: one signature-verified path. */
/*
 * Load and run the signed loader of u, which the caller read once and
 * closes: the name the signature covers, the loader the kernel verifies
 * and what the caller then measures and archives are all those bytes.
 * label names them in messages. A Java upatch takes java_apply().
 * refused, unless it is NULL, takes each link of the plan that its device
 * refused, whether or not that failed the load.
 */
static int upatch_apply(struct upatch *u, const char *label, bool verify_only,
			struct op_report *rep, int root_fd,
			struct upatch_target_err *target_err,
			struct link_refusals *refused)
{
	struct signed_load sl = {
		.u				= u,
		.label				= label,
		.rep				= rep,
		.verify_only			= verify_only,
		.root_fd			= root_fd,
		.target_err			= target_err,
		.refused			= refused,
		.map_fd				= -1,
		.prog_fd			= -1,
		.policy_map_fd			= -1,
		.socket_policy_map_fd		= -1,
		.shared_policy_map_idx		= UPATCH_MAPS_MAX,
		.shared_socket_policy_map_idx	= UPATCH_MAPS_MAX,
	};
	int ret;

	if (u->hdr.type == UPATCH_TYPE_JAVA)
		return java_apply(u, label, verify_only, rep);
	sl.vlog = xmalloc(VERIFIER_LOG_MAX);
	if (!sl.vlog) {
		rep_fail(rep, "parse", "unknown", ENOMEM, "out of memory");
		return 1;
	}
	sl.vlog[0] = '\0';
	ret = signed_load_run(&sl);
	signed_load_release(&sl);
	return ret;
}

int upatch_restore(const char *path, int root_fd,
		   struct upatch_target_err *target)
{
	struct upatch u;
	int ret;

	ret = upatch_open(path, &u);
	if (ret) {
		pr_err("upatch: cannot open %s: %s",
		       path, strerror(-ret));
		return 1;
	}
	ret = upatch_apply(&u, path, false, NULL, root_fd, target, NULL);
	upatch_close(&u);
	return ret;
}

static int preflight_lsm_pin_failed(const char *op, int err,
				    struct op_report *rep)
{
	const char *cat = cat_from_pin_errno(err);

	pr_err("%s: pre-flight refused (category: %s%s): open %s: %s", op, cat,
	       err == ENOENT ? ", message: lsm_detached" : "", LSM_LINK_PIN,
	       strerror(err));
	rep_fail(rep, "pre_flight", cat, err, "cannot open the LSM link pin");
	return -1;
}

/*
 * The tamper gate before any BPF_PROG_LOAD: a concurrent operator who
 * advanced the register, a detached LSM or a missing anchor surface
 * here, without touching kernel state.
 */
static int upatch_preflight(const char *op, const char *expect_chain,
			    struct op_report *rep)
{
	__u8 want[CHAIN_DIGEST_LEN], have[CHAIN_DIGEST_LEN];
	char have_hex[2 * CHAIN_DIGEST_LEN + 1];
	char abi_detail[KERNEL_ABI_DETAIL_MAX];
	key_serial_t keyring, serial;
	int fd, ret;

	ret = kernel_abi_check(abi_detail, sizeof(abi_detail));
	if (ret) {
		pr_err("%s: pre-flight refused (category: kernel_abi_unsupported, message: %s)",
		       op, abi_detail);
		rep_fail(rep, "pre_flight", "kernel_abi_unsupported",
			 EOPNOTSUPP, abi_detail);
		return ret;
	}

	if (trust_anchor_keyring(&keyring, &serial, rep))
		return -1;

	fd = bpf_obj_get(LSM_LINK_PIN);
	if (fd < 0)
		return preflight_lsm_pin_failed(op, errno, rep);
	close(fd);

	if (!expect_chain)
		return 0;

	/* The option parser took only this many hex digits. */
	if (hex_decode(expect_chain, want, sizeof(want)))
		return -EINVAL;
	ret = chain_read(have);
	if (ret) {
		pr_err("%s: pre-flight refused (category: tpm_error): cannot read the register to compare it with --expect-chain: %s",
		       op, strerror(-ret));
		rep_fail(rep, "pre_flight", "tpm_error", -ret,
			 "cannot read the register");
		return -1;
	}
	if (memneq_explicit(want, have, sizeof(want))) {
		hex_encode(have, sizeof(have), have_hex);
		pr_err("%s: pre-flight refused (category: tampered, message: chain_drift): live register %s is not the expected one",
		       op, have_hex);
		rep_fail(rep, "pre_flight", "tampered", EPERM, "chain_drift");
		return -1;
	}
	return 0;
}

/*
 * The register and the log advance together, so an extend that could
 * not be logged must not happen: refuse before any state changes.
 */
static int eventlog_room(struct op_report *rep, const char *op)
{
	struct config cfg __cleanup(config_clear);
	int ret;

	ret = config_load(&cfg);
	if (ret) {
		pr_err("upatch %s: configuration unreadable: %s; refused, nothing loaded or extended",
		       op, strerror(-ret));
		rep_fail(rep, "pre_flight", "unknown", -ret,
			 "configuration unreadable");
		return -1;
	}
	if (eventlog_would_exceed(cfg.eventlog_max_bytes, 1)) {
		pr_err("upatch %s: eventlog %s would exceed eventlog.max_bytes %llu; refused, nothing loaded or extended",
		       op, eventlog_path(), cfg.eventlog_max_bytes);
		rep_fail(rep, "pre_flight", "eventlog_full", ENOSPC,
			 "eventlog would exceed eventlog.max_bytes");
		return -1;
	}
	return 0;
}

/*
 * A caller built from other sources than this target makes every later
 * comparison meaningless, so the version check runs first.
 */
static int version_gate(const char *expect_version_id, struct op_report *rep,
			const char *op)
{
	if (!expect_version_id)
		return 0;
	if (strcmp(expect_version_id, shirudo_version_id) != 0) {
		pr_err("upatch %s: version mismatch, the operator expects %s and the target is %s; deploy a matching shirudo",
		       op, expect_version_id, shirudo_version_id);
		rep_fail(rep, "pre_flight", "version_mismatch", EPERM,
			 "SHIRUDO_VERSION_ID mismatch (operator vs target)");
		return -1;
	}
	return 0;
}

/* Eventlog entry ("upatch_load" / "upatch_unload") mirroring an extend. */
static int format_upatch_event(const char *type, const char *name,
			       const __u8 payload[32],
			       const __u8 event[32], const char *reason,
			       char *buf, size_t size)
{
	struct json_emit e = { .buf = buf, .cap = size };
	char payload_hex[65];

	hex_encode(payload, 32, payload_hex);
	eventlog_record_open(&e, type, event);
	json_obj_open_key(&e, "upatch");
	json_kv_string(&e, "name", name);
	json_kv_string(&e, "payload_sha256", payload_hex);
	json_obj_close(&e);
	if (reason)
		json_kv_string(&e, "reason", reason);
	json_obj_close(&e);

	if (e.err) {
		pr_err("eventlog: %s entry encode failed: %s", type,
		       strerror(-e.err));
		return e.err;
	}
	return 0;
}

/*
 * Each operator operation is its own register event, where boot restore
 * coalesces into one. A missing TPM or register is an error, never an
 * unmeasured success: init guarantees the register exists. *measured
 * tells a failure after the register moved from one before it.
 */
static int upatch_chain_event_locked(__u32 payload_type, bool load,
				     const char *op, const char *name,
				     const __u8 payload[32],
				     const char *reason, char out_chain[65],
				     bool *measured)
{
	const char *type = eventlog_upatch_record(payload_type, load);
	char record[4096], chain_hex[65];
	__u8 event[32], chain[32];
	int ret;

	if (out_chain)
		out_chain[0] = '\0';
	if (measured)
		*measured = false;
	ret = chain_upatch_event(chain_upatch_tag(payload_type, load), name,
				 payload, event);
	if (ret) {
		pr_err("upatch %s: cannot hash the event (category: tpm_error)",
		       op);
		return ret;
	}
	/*
	 * The record is written out before the extend, which nothing takes
	 * back: one that cannot be encoded then stops the event unmeasured,
	 * where after the extend it would leave the register ahead of the
	 * log.
	 */
	ret = format_upatch_event(type, name, payload, event, reason, record,
				  sizeof(record));
	if (ret)
		return ret;

	ret = chain_extend(event, chain);
	if (ret == -ENODEV) {
		pr_err("upatch %s: TPM register unavailable (category: tpm_error): not measured; shirudo needs the register init bound this boot",
		       op);
		return ret;
	}
	if (ret == -EACCES) {
		pr_err("upatch %s: register is not the one init bound (category: tampered): not measured",
		       op);
		return ret;
	}
	/* A lost answer or a failed read back: the register may have moved. */
	if (ret) {
		pr_err("upatch %s: register extend failed (category: tpm_error): the TPM may have taken the event without its record",
		       op);
		return ret;
	}
	if (measured)
		*measured = true;
	ret = eventlog_append(record);
	if (ret) {
		pr_err("upatch %s: eventlog append failed after the extend: register and log disagree",
		       op);
		return ret;
	}
	hex_encode(chain, 32, chain_hex);
	if (out_chain)
		memcpy(out_chain, chain_hex, sizeof(chain_hex));
	pr_audit("upatch %s: %s measured, register %s", op, name, chain_hex);
	return 0;
}

/* A register other than the one init set up is a verdict, not a TPM fault. */
static const char *chain_event_category(int ret, bool measured)
{
	return !measured && ret == -EACCES ? "tampered" : "tpm_error";
}

static int format_link_refused(const char *name, const __u8 payload[32],
			       const struct link_refusal *r,
			       const char *category, const __u8 event[32],
			       char *buf, size_t size)
{
	struct json_emit e = { .buf = buf, .cap = size };
	char payload_hex[65], device[sizeof(r->device)];

	hex_encode(payload, 32, payload_hex);
	/* Root names a device, with any byte but a slash, a colon and a space. */
	memcpy(device, r->device, sizeof(device));
	text_sanitize(device, strlen(device), false);
	eventlog_record_open(&e, "link_refused", event);
	json_obj_open_key(&e, "upatch");
	json_kv_string(&e, "name", name);
	json_kv_string(&e, "payload_sha256", payload_hex);
	json_obj_close(&e);
	json_obj_open_key(&e, "link");
	json_kv_string(&e, "program", r->program);
	if (r->build_id[0]) {
		json_kv_string(&e, "build_id", r->build_id);
		json_kv_int(&e, "offset", r->offset);
	} else {
		json_kv_int(&e, "ifindex", r->ifindex);
		json_kv_string(&e, "device", device);
	}
	json_kv_string(&e, "category", category);
	json_obj_close(&e);
	json_obj_close(&e);
	return e.err;
}

static int link_refused_event(const char *name, const __u8 payload[32],
			      const struct link_refusal *r,
			      const char *category, __u8 event[32])
{
	if (r->build_id[0])
		return chain_uprobe_refused_event(name, payload, r->program,
						  r->build_id, r->offset,
						  category, event);
	return chain_link_refused_event(name, payload, r->program, r->ifindex,
					category, event);
}

/*
 * As for a upatch event, the record is written out before the extend,
 * which nothing takes back, and a missing register is an error.
 * chain_hex takes the register value the event leaves.
 */
static int measure_link_refused(const char *op, const char *name,
				const __u8 payload[32],
				const struct link_refusal *r,
				char chain_hex[65])
{
	const char *category = cat_from_attach_err(r->err);
	const char *by = r->build_id[0] ? "file" : "device";
	char record[EVENTLOG_LINE_MAX];
	__u8 event[32], chain[32];
	int ret;

	ret = link_refused_event(name, payload, r, category, event);
	if (!ret)
		ret = format_link_refused(name, payload, r, category, event,
					  record, sizeof(record));
	if (ret) {
		pr_err("upatch %s: cannot write the record of a link of %s that its %s refused: %s",
		       op, name, by, strerror(-ret));
		return ret;
	}
	ret = chain_extend(event, chain);
	if (ret == -ENODEV) {
		pr_err("upatch %s: TPM register unavailable (category: tpm_error): a link of %s that its %s refused is not recorded",
		       op, name, by);
		return ret;
	}
	if (ret == -EACCES) {
		pr_err("upatch %s: register is not the one init bound (category: tampered): a link of %s that its %s refused is not recorded",
		       op, name, by);
		return ret;
	}
	if (ret) {
		pr_err("upatch %s: register extend failed (category: tpm_error): the TPM may have taken the event of a refused link of %s without its record",
		       op, name);
		return ret;
	}
	ret = eventlog_append(record);
	if (ret) {
		pr_err("upatch %s: eventlog append failed after the extend of a refused link of %s: %s; register and log disagree",
		       op, name, strerror(-ret));
		/* Not the EACCES of a register that is another's. */
		return -EIO;
	}
	hex_encode(chain, 32, chain_hex);
	if (r->build_id[0])
		pr_audit("upatch %s: %s program %s refused at offset 0x%x of a file of build %s, %s; measured, register %s",
			 op, name, r->program, r->offset, r->build_id, category,
			 chain_hex);
	else
		pr_audit("upatch %s: %s program %s refused on %s (ifindex %u), %s; measured, register %s",
			 op, name, r->program, r->device[0] ? r->device : "?",
			 r->ifindex, category, chain_hex);
	return 0;
}

/*
 * 0 when the eventlog takes records more, -ENOSPC when it has no room
 * for them, or the negative errno that kept its limit from being read.
 */
static int eventlog_fits(__u64 records)
{
	struct config cfg __cleanup(config_clear);
	int ret;

	ret = config_load(&cfg);
	if (ret)
		return ret;
	return eventlog_would_exceed(cfg.eventlog_max_bytes, records) ? -ENOSPC : 0;
}

/* Whether no refusal before the i-th is of its program and its kind. */
static bool link_refusal_first(const struct link_refusals *refused, size_t i)
{
	const struct link_refusal *r = &refused->list[i];
	size_t j;

	for (j = 0; j < i; j++) {
		if (refused->list[j].err == r->err &&
		    !strcmp(refused->list[j].program, r->program))
			return false;
	}
	return true;
}

/* Whether the i-th refusal gets a record: the first of its kind this boot. */
static bool link_refusal_new(const char *name, const char *payload_hex,
			     const struct link_refusals *refused, size_t i,
			     const struct measured_set *noted)
{
	const struct link_refusal *r = &refused->list[i];

	return link_refusal_first(refused, i) &&
	       !measured_link_refused(noted, name, payload_hex, r->program,
				      cat_from_attach_err(r->err));
}

/*
 * One record a boot for each program of the upatch and each kind of
 * refusal, with the first device or file that gave it: a program can meet
 * one refusal on many devices, and each pass meets a standing one again.
 * noted holds this boot's records, and the caller the register lock.
 * 0, or the negative errno of the first refusal that was not recorded,
 * -ENOSPC for one the eventlog has no room for: the register and the log
 * advance together, so that one and those after it are in the journal
 * alone. chain_hex takes the register value after each record, and stays
 * as it is without one. *category is the failure category of that errno.
 */
static int note_link_refusals(const char *op, const char *name,
			      const __u8 payload[32],
			      const struct link_refusals *refused,
			      const struct measured_set *noted,
			      char chain_hex[65], const char **category)
{
	char payload_hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	size_t i;
	int ret;

	hex_encode(payload, UPATCH_PAYLOAD_HASH_LEN, payload_hex);
	for (i = 0; i < refused->nr; i++) {
		const struct link_refusal *r = &refused->list[i];

		if (!link_refusal_new(name, payload_hex, refused, i, noted))
			continue;
		ret = eventlog_fits(1);
		if (ret) {
			*category = ret == -ENOSPC ? "eventlog_full" : "unknown";
			pr_err("upatch %s: a refused link of %s program %s is not recorded (category: %s): %s",
			       op, name, r->program, *category,
			       ret == -ENOSPC ? "no room below eventlog.max_bytes" :
			       strerror(-ret));
			return ret;
		}
		ret = measure_link_refused(op, name, payload, r, chain_hex);
		if (ret) {
			*category = ret == -EACCES ? "tampered" : "tpm_error";
			return ret;
		}
	}
	return 0;
}

/*
 * A load writes a record for each refused link beside its own,
 * and only its attach tells how many. One that the eventlog has no room
 * for would be a refusal no verifier sees, so the load is refused as one
 * without room for its own record is. 0 when all of them fit, or 1 after
 * a report, for the caller to undo the load.
 */
static int load_records_fit(const char *name, const __u8 payload[32],
			    const struct link_refusals *refused,
			    struct op_report *rep)
{
	char payload_hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	struct measured_set *noted;
	__u64 records = 1;
	size_t i;
	int ret;

	if (!refused->nr)
		return 0;
	ret = measured_set_boot(&noted);
	if (ret) {
		pr_err("upatch load: cannot read this boot's records: %s",
		       strerror(-ret));
		rep_fail(rep, "tpm_extend", "tpm_error", ret,
			 "cannot read this boot's records; the load was undone");
		return 1;
	}
	hex_encode(payload, UPATCH_PAYLOAD_HASH_LEN, payload_hex);
	for (i = 0; i < refused->nr; i++)
		records += link_refusal_new(name, payload_hex, refused, i, noted);
	measured_set_free(noted);
	ret = eventlog_fits(records);
	if (!ret)
		return 0;
	if (ret == -ENOSPC) {
		pr_err("upatch load: eventlog %s has no room below eventlog.max_bytes for the %llu records of %s and of its refused links",
		       eventlog_path(), records, name);
		rep_fail(rep, "tpm_extend", "eventlog_full", ret,
			 "no room in the eventlog for the refused links; the load was undone");
	} else {
		pr_err("upatch load: configuration unreadable: %s",
		       strerror(-ret));
		rep_fail(rep, "tpm_extend", "unknown", ret,
			 "configuration unreadable; the load was undone");
	}
	return 1;
}

/*
 * The load keeps its result: it is measured or undone by now, and the
 * journal has what kept a refusal out of the eventlog.
 */
static void note_load_refusals(const char *name, const __u8 payload[32],
			       const struct link_refusals *refused,
			       char chain_hex[65])
{
	struct measured_set *noted;
	const char *category;
	int ret;

	if (!refused->nr)
		return;
	ret = measured_set_boot(&noted);
	if (ret) {
		pr_err("upatch load: cannot read this boot's records: %s; the links of %s that devices or files refused are not recorded",
		       strerror(-ret), name);
		return;
	}
	note_link_refusals("load", name, payload, refused, noted, chain_hex, &category);
	measured_set_free(noted);
}

static int append_json_record(const char *path, const char *json, size_t len)
{
	struct stat st;
	char last;
	off_t original_size;
	int fd, ret = 0;

	if (!path || !path[0] || !json)
		return -EINVAL;
	fd = seal_output_open(path, O_RDWR | O_CREAT | O_APPEND, 0644);
	if (fd < 0)
		return fd;
	ret = lock_exclusive(fd);
	if (ret)
		goto out;
	if (fstat(fd, &st) != 0) {
		ret = -errno;
		goto out_unlock;
	}
	if (!S_ISREG(st.st_mode)) {
		ret = -EINVAL;
		goto out_unlock;
	}
	original_size = st.st_size;
	if (original_size > 0) {
		ssize_t n = pread(fd, &last, 1, original_size - 1);

		if (n != 1) {
			ret = n < 0 ? -errno : -EIO;
			goto out_unlock;
		}
		if (last != '\n')
			ret = write_complete(fd, "\n", 1);
	}
	if (!ret)
		ret = write_complete(fd, json, len);
	if (!ret)
		ret = write_complete(fd, "\n", 1);
	if (!ret && fsync(fd) != 0)
		ret = -errno;
	if (ret && ftruncate(fd, original_size) != 0)
		pr_warn("upatch map: could not roll back partial JSON append to %s: %s",
			path, strerror(errno));
out_unlock:
	flock(fd, LOCK_UN);
out:
	if (close(fd) != 0 && !ret)
		ret = -errno;
	return ret;
}

static int print_json_record(const char *json, size_t len)
{
	int ret;

	ret = write_complete(STDOUT_FILENO, json, len);
	if (!ret)
		ret = write_complete(STDOUT_FILENO, "\n", 1);
	return ret;
}

static int emit_json_record(const char *path, const char *json, size_t len)
{
	return path ? append_json_record(path, json, len) :
		print_json_record(json, len);
}

static int persist_upatch(const __u8 *buf, size_t len, const char *name)
{
	char dst[PATH_MAX];
	int ret;

	ret = seal_mkdir_p(UPATCHES_DIR, 0700);
	if (ret) {
		pr_err("upatch: cannot create %s: %s",
		       UPATCHES_DIR, strerror(-ret));
		return ret;
	}
	if (strsprintf(dst, sizeof(dst), "%s/%s.upatch", UPATCHES_DIR,
		       name) < 0)
		return -ENAMETOOLONG;

	return seal_write_file(dst, buf, len, 0644);
}

struct op_args {
	const char	*file;
	const char	*expect_chain;
	const char	*expect_version_id;
	const char	*report;
	bool		skip_preflight;
	bool		loaded_is_done;
};

/*
 * The options and the file of a load or an unload into args, which the
 * caller zeroed: 0 to go on, or the status to exit with, 0 after help.
 */
static int parse_op_args(int argc, const char **argv, const char *verb,
			 const struct help *help, struct op_args *args)
{
	__u8 want[CHAIN_DIGEST_LEN];
	struct opt_parser p;
	char command[16];
	int opt;

	if (strsprintf(command, sizeof(command), "upatch %s", verb) < 0)
		return EXIT_USAGE;
	OPT_INIT(&p, command, upatch_op_opts, help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case UPATCH_OP_EXPECT_CHAIN:
			if (hex_decode(p.value, want, sizeof(want))) {
				opt_usage(&p, "--expect-chain must be %d hexadecimal characters",
					  2 * CHAIN_DIGEST_LEN);
				return EXIT_USAGE;
			}
			args->expect_chain = p.value;
			break;
		case UPATCH_OP_EXPECT_VERSION_ID:
			args->expect_version_id = p.value;
			break;
		case UPATCH_OP_REPORT:
			args->report = p.value;
			break;
		case OPT_ARG:
			if (args->file) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			args->file = p.value;
			break;
		case OPT_DONE:
			return OPT_DONE;
		default:
			return EXIT_USAGE;
		}
	}
	if (!args->file) {
		opt_usage(&p, "takes %s", help == &upatch_load_help ?
			  "<file>" : "<directive>");
		return EXIT_USAGE;
	}
	return 0;
}

static int wipe_dir_flat(const char *dir)
{
	struct dirent *e;
	int dfd, ret = 0;
	DIR *d;

	d = opendir(dir);
	if (!d)
		return -errno;
	dfd = dirfd(d);
	if (dfd < 0) {
		ret = -errno;
		closedir(d);
		return ret;
	}
	while ((e = readdir(d))) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (unlinkat(dfd, e->d_name, 0) != 0 && errno != ENOENT) {
			ret = -errno;
			break;
		}
	}
	closedir(d);
	if (ret)
		return ret;
	if (rmdir(dir) != 0 && errno != ENOENT)
		return -errno;
	return 0;
}

/* Unlinking the link pin drops its last reference, which detaches. */
static int remove_pin_dir(const char *name)
{
	int grant __cleanup(pin_grant_close) = -1;
	char dir[PATH_MAX], maps_dir[PATH_MAX + 8];
	char serializers_dir[PATH_MAX + 16];
	struct stat st;
	int ret;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	if (strsprintf(maps_dir, sizeof(maps_dir), "%s/maps", dir) < 0)
		return -ENAMETOOLONG;
	if (strsprintf(serializers_dir, sizeof(serializers_dir),
		       "%s/serializers", dir) < 0)
		return -ENAMETOOLONG;
	grant = pin_grant_open(name);
	if (grant < 0)
		return grant;
	if (stat(maps_dir, &st) == 0) {
		ret = wipe_dir_flat(maps_dir);
		if (ret)
			return ret;
	}
	if (stat(serializers_dir, &st) == 0) {
		ret = wipe_dir_flat(serializers_dir);
		if (ret)
			return ret;
	}
	return wipe_dir_flat(dir);
}

/*
 * The operator's file is read once, into memory: the name and payload
 * measured, the program loaded and the copy archived all come from that
 * one read. A copy on disk, under a name another command can take, or a
 * file read again, could set them apart.
 */
static int read_upatch(const char *src, int fd, __u8 **buf, size_t *len,
		       struct upatch *u)
{
	int ret;

	*buf = NULL;
	*len = 0;
	ret = fd < 0 ? read_file(src, UPATCH_FILE_MAX, buf, len) :
		       read_fd(fd, src, UPATCH_FILE_MAX, buf, len);
	if (ret)
		return ret;
	ret = upatch_open_memory(*buf, *len, u);
	if (ret) {
		xfree(*buf, *len + 1);
		*buf = NULL;
		*len = 0;
	}
	return ret;
}

/*
 * A failure here leaves the jars or the options a JVM started next reads
 * out of step with the agents loaded, which the next upatch command and
 * init bring back in line. It refuses nothing: a jar it keeps by mistake
 * belongs to no archive, and one it cannot account for it keeps.
 */
static void java_options_sync(const char *op)
{
	int ret = java_agents_sync();

	if (ret)
		pr_warn("upatch %s: cannot update %s: %s; JVMs started now do not see the change",
			op, JAVA_ENV_PATH, strerror(-ret));
}

/*
 * Take a load the register did not record back out: pins or jar, then
 * archive. A Java upatch has no pins and a BPF one no jar.
 */
static int undo_load(const char *name, __u32 type)
{
	char persisted[PATH_MAX];
	int ret;

	ret = type == UPATCH_TYPE_JAVA ? java_agent_retire(name) :
					 remove_pin_dir(name);
	if (!ret && strsprintf(persisted, sizeof(persisted), "%s/%s.upatch",
			       UPATCHES_DIR, name) >= 0 &&
	    unlink(persisted) != 0 && errno != ENOENT)
		ret = -errno;
	return ret;
}

static void unload_unmeasured(const char *name, __u32 type)
{
	int ret = undo_load(name, type);

	if (ret)
		pr_err("upatch load: %s is loaded but not measured and could not be undone: %s",
		       name, strerror(-ret));
	else
		pr_err("upatch load: %s was not measured; the load was undone",
		       name);
}

/* The rest are still undone when one fails; *ctx keeps the first error. */
static int undo_unmeasured_pin(const char *name, void *ctx)
{
	int *failed = ctx, ret = undo_load(name, UPATCH_TYPE_SIGNED_BPF);

	if (ret) {
		pr_err("upatch: %s is pinned without a record of this boot and could not be undone: %s",
		       name, strerror(-ret));
		if (!*failed)
			*failed = ret;
	} else {
		pr_audit("upatch: %s was pinned without a record of this boot; the load was undone",
			 name);
	}
	return 0;
}

static int undo_unmeasured_archive(const char *name, const char *path,
				   void *ctx)
{
	int *failed = ctx, ret = 0;

	if (unlink(path) != 0 && errno != ENOENT)
		ret = -errno;
	if (ret) {
		pr_err("upatch: %s is archived without a record of its load and could not be removed: %s",
		       name, strerror(-ret));
		if (!*failed)
			*failed = ret;
	} else {
		pr_audit("upatch: %s was archived without a record of its load; the archive was removed",
			 name);
	}
	return 0;
}

/*
 * A load that a signal stopped between its pins and its extend, or an
 * unload stopped between its append and its detach, left pins the
 * register does not cover, and an archive root brought back after its
 * unload is one the records do not cover either; status reports both
 * meanwhile. Every upatch command undoes them before it acts, under the
 * register lock a load holds from before its pins to its append, so that
 * the scan never takes a load in flight for one that was stopped. A
 * command whose pass cannot read the records or take out what they do
 * not cover refuses: a load beside such pins could share their directory
 * under one name, and its own record would not tell the two apart. The
 * records count only as the register vouches for them: the eventlog and
 * the boot ID are paths root can bind over in a namespace of its own.
 *
 * A load names the upatch it is about to record, and is refused when the
 * records hold as many names as their readers take: one more would fail
 * this pass for every later load and unload, and boot restore with it.
 */
static int undo_unmeasured(struct op_report *rep, const char *op,
			   const char *load)
{
	struct measured_set *set;
	int failed = 0, ret;
	bool full;

	ret = measured_set_boot(&set);
	if (ret == -EBADMSG) {
		pr_err("upatch %s: this boot's eventlog records do not fold to the measurement register; refused, nothing changed",
		       op);
		rep_fail(rep, "tpm_extend", "tampered", -ret,
			 "this boot's records do not fold to the register");
		return ret;
	}
	if (ret) {
		pr_err("upatch %s: cannot read this boot's records: %s; refused, nothing changed",
		       op, strerror(-ret));
		rep_fail(rep, "tpm_extend", "tpm_error", ret,
			 "cannot read this boot's records");
		return ret;
	}
	ret = measured_unmeasured_pins(set, undo_unmeasured_pin, &failed);
	if (ret >= 0)
		ret = measured_unmeasured_archives(set, undo_unmeasured_archive,
						   &failed);
	full = load && !measured_room(set, load);
	measured_set_free(set);
	if (ret >= 0)
		ret = failed;
	if (!ret && full) {
		pr_err("upatch %s: %d upatches are loaded, the most a target holds; refused, nothing loaded or extended",
		       op, MEASURED_MAX);
		rep_fail(rep, "pre_flight", "upatches_full", ENOSPC,
			 "the most upatches a target holds are loaded");
		return -ENOSPC;
	}
	if (!ret) {
		java_options_sync(op);
		return 0;
	}
	pr_err("upatch %s: cannot undo what this boot's records do not cover: %s; refused",
	       op, strerror(-ret));
	rep_fail(rep, "tpm_extend", "tpm_error", ret,
		 "cannot undo what this boot's records do not cover");
	return ret;
}

/*
 * The mark of a upatch boot restore left out goes once it is loaded
 * again, or once its signer's directive says that it is to stay unloaded.
 */
static void unrestored_forget(const char *op, const char *name)
{
	int ret = upatch_unrestored_clear(name);

	if (ret)
		pr_warn("upatch %s: cannot remove the mark boot restore left for %s: %s",
			op, name, strerror(-ret));
}

/* fd, when it is one, is the file to read; args->file then only names it. */
static int upatch_load(const struct op_args *args, int fd)
{
	const char *file = args->file, *report = args->report;
	char name[UPATCH_NAME_MAX + 1] = {};
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN], live[UPATCH_PAYLOAD_HASH_LEN];
	struct op_report rep = { .op = "upatch_load", .phase = "done" };
	struct link_refusals refused = {};
	struct upatch u = {};
	bool measured;
	int err, lock = -1, ret = 1;
	__u8 *buf = NULL;
	size_t len = 0;

	rep.path = file;

	if (version_gate(args->expect_version_id, &rep, "load") != 0)
		goto done;

	err = read_upatch(file, fd, &buf, &len, &u);
	if (err == -ENOEXEC) {
		pr_err("upatch load: %s is an unsigned BPF object from `shirudo build --bpf`; shirudo loads only signed upatches",
		       file);
		rep_fail(&rep, "parse", "parser_rejected", ENOEXEC,
			 "unsigned BPF object");
		goto done;
	}
	if (err) {
		pr_err("upatch load: read %s: %s", file, strerror(-err));
		rep_fail(&rep, "parse", "parser_rejected", -err,
			 "cannot read .upatch");
		goto done;
	}
	upatch_header_name(&u, name);
	memcpy(payload, u.hdr.payload_sha256, sizeof(payload));
	hex_encode(payload, sizeof(payload), rep.payload_hex);
	rep.name = name;
	if (upatch_is_unload(&u)) {
		pr_err("upatch load: %s is an unload directive; use `shirudo upatch unload`",
		       file);
		rep_fail(&rep, "parse", "parser_rejected", 0,
			 "is an UNLOAD directive");
		goto done;
	}
	if (!upatch_name_valid(name)) {
		pr_err("upatch load: refusing unsafe upatch name '%s'", name);
		rep_fail(&rep, "parse", "parser_rejected", 0,
			 "unsafe upatch name");
		goto done;
	}

	if (!args->skip_preflight &&
	    upatch_preflight("upatch load", args->expect_chain, &rep) != 0) {
		if (!rep.category)
			rep_fail(&rep, "pre_flight", "tampered", EPERM,
				 "pre-flight check failed");
		goto done;
	}

	if (eventlog_room(&rep, "load") != 0)
		goto done;
	lock = eventlog_lock();
	if (lock < 0) {
		pr_err("upatch load: cannot take the register lock: %s (category: tpm_error); nothing loaded",
		       strerror(-lock));
		rep_fail(&rep, "tpm_extend", "tpm_error", -lock,
			 "cannot take the register lock");
		goto done;
	}
	if (undo_unmeasured(&rep, "load", name))
		goto done;
	/*
	 * Past the undo pass a payload on the pins is a load this boot's
	 * records hold, and only an unload removes it. A load over a live
	 * upatch rebinds its serializer pins to maps nothing reads, and an
	 * undo of that load would take the live one's pins and archive with
	 * it. An install of the very payload loaded is done: bpm retries one
	 * that a stop cut off between this load and its own record.
	 */
	err = upatch_loaded_payload(name, live);
	if (!err && args->loaded_is_done &&
	    !memcmp(live, payload, sizeof(live))) {
		pr_info("upatch load: %s is already loaded with this payload",
			name);
		rep.ok = true;
		rep.category = "already_loaded";
		ret = 0;
		goto done;
	}
	if (!err || err == -ESTALE) {
		pr_err("upatch load: %s is already loaded%s; unload it with its signed directive first",
		       name, err ? ", without the jar it archived" : "");
		rep_fail(&rep, "pin", "already_loaded", EEXIST,
			 "upatch already loaded");
		goto done;
	}
	if (err != -ENOENT) {
		pr_err("upatch load: cannot tell whether %s is loaded: %s; nothing loaded",
		       name, strerror(-err));
		rep_fail(&rep, "pin", "unknown", -err,
			 "cannot tell whether the upatch is loaded");
		goto done;
	}

	if (upatch_apply(&u, file, false, &rep, -1, NULL, &refused) != 0) {
		note_load_refusals(name, payload, &refused, rep.chain_after);
		goto done;
	}
	if (load_records_fit(name, payload, &refused, &rep)) {
		unload_unmeasured(name, u.hdr.type);
		goto done;
	}

	/*
	 * Persist before measuring: the archive is the intent boot restore
	 * replays, and an event for a upatch that will not survive a reboot
	 * would drift from it. A load whose archive copy fails, a file system
	 * root filled say, or one the register then refuses to take is
	 * undone, pins and archive, so that no upatch runs unmeasured; a
	 * caller who stops this process first gets the same from the next
	 * upatch command, and from the next init, which refuses to restore
	 * what the register does not cover.
	 */
	err = persist_upatch(buf, len, name);
	if (err) {
		pr_err("upatch load: loaded but not archived under %s: %s; not measured",
		       UPATCHES_DIR, strerror(-err));
		unload_unmeasured(name, u.hdr.type);
		rep_fail(&rep, "persist", "unknown", -err,
			 "persist failed; the load was undone");
		goto done;
	}

	err = upatch_chain_event_locked(u.hdr.type, true, "load", name,
					payload, NULL, rep.chain_after,
					&measured);
	if (err) {
		if (!measured)
			unload_unmeasured(name, u.hdr.type);
		rep_fail(&rep, "tpm_extend", chain_event_category(err, measured),
			 err, measured ?
			 "eventlog append failed after the extend" :
			 "chain extend failed; the load was undone");
		goto done;
	}
	note_load_refusals(name, payload, &refused, rep.chain_after);
	if (u.hdr.type == UPATCH_TYPE_JAVA)
		java_options_sync("load");
	else if (upatch_tcx_pinned(name))
		upatch_tcx_arrange();
	unrestored_forget("load", name);
	rep.ok = true;
	rep.phase = "done";
	rep.tpm_present = rep.chain_after[0] != '\0';
	ret = 0;
done:
	eventlog_unlock(lock);
	link_refusals_free(&refused);
	if (ret == 1 && rep.category &&
	    !strcmp(rep.category, "attach_target_missing"))
		ret = UPATCH_INSTALL_TARGET_MISSING;
	upatch_close(&u);
	xfree(buf, len + 1);
	if (report)
		report_emit(report, &rep);
	report_free(&rep);
	return ret;
}

static int cmd_upatch_load(int argc, const char **argv)
{
	struct op_args args = {};
	int err;

	err = parse_op_args(argc, argv, "load", &upatch_load_help, &args);
	if (err)
		return err == OPT_DONE ? 0 : err;
	err = upatch_load(&args, -1);
	/* Only the tree sync tells a missing target apart; 2 is a usage error. */
	return err == UPATCH_INSTALL_TARGET_MISSING ? 1 : err;
}

/*
 * The unload of a Java upatch, under the register lock and past the
 * directive's verification: the archive must be the Java load the
 * directive names, then the event, then the jar and the archive go and
 * the options follow. 0 on success, 1 refused or failed.
 */
static int java_unload_locked(const char *name,
			      const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			      const char *persisted, struct op_report *rep)
{
	struct upatch archived;
	__u32 type;
	int err;

	err = upatch_archive_verify(name, payload, &archived);
	if (err == -ESTALE && access(persisted, F_OK)) {
		pr_info("upatch unload: %s already unloaded (no archive)", name);
		java_options_sync("unload");
		rep->ok = true;
		rep->category = "already_unloaded";
		strscpy_literal(rep->message, "already unloaded");
		return 0;
	}
	if (!err) {
		type = archived.hdr.type;
		upatch_close(&archived);
		if (type != UPATCH_TYPE_JAVA)
			err = -ESTALE;
	}
	if (err) {
		pr_err("upatch unload: refused (category: payload_mismatch): %s is not the Java upatch the directive expects",
		       persisted);
		rep_fail(rep, "pin", "payload_mismatch",
			 err == -ESTALE ? EPERM : -err,
			 "archived payload does not match directive");
		return 1;
	}
	err = upatch_chain_event_locked(UPATCH_TYPE_JAVA, false, "unload",
					name, payload, NULL, rep->chain_after,
					NULL);
	if (err) {
		rep_fail(rep, "tpm_extend", chain_event_category(err, false),
			 err, "chain extend failed; nothing removed");
		return 1;
	}
	err = java_agent_retire(name);
	if (!err && unlink(persisted) && errno != ENOENT)
		err = -errno;
	if (err) {
		pr_err("upatch unload: measured, but failed to remove %s: %s; repeat the unload",
		       name, strerror(-err));
		rep_fail(rep, "pin", "detach_failed", -err,
			 "removal failed after the event was measured");
		return 1;
	}
	java_options_sync("unload");
	pr_info("upatch unload: %s removed", name);
	rep->ok = true;
	rep->phase = "done";
	rep->tpm_present = rep->chain_after[0] != '\0';
	return 0;
}

/* fd, when it is one, is the file to read; args->file then only names it. */
static int upatch_unload(const struct op_args *args, int fd)
{
	const char *file = args->file, *report = args->report;
	struct op_report rep = { .op = "upatch_unload", .phase = "done" };
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN] = {};
	char name[UPATCH_NAME_MAX + 1] = {};
	int err, lock = -1, pinned, ret = 1;
	char persisted[PATH_MAX];
	struct upatch u = {};
	__u8 *buf = NULL;
	size_t len = 0;
	bool had_tcx;

	rep.path = file;

	if (version_gate(args->expect_version_id, &rep, "unload") != 0)
		goto done;

	/*
	 * Read once, as a load is: the target and the payload the kernel's
	 * signature check covers must be the bytes acted on after it, and a
	 * file of root's is root's to rewrite between the two.
	 */
	err = read_upatch(file, fd, &buf, &len, &u);
	if (err) {
		pr_err("upatch unload: read %s: %s", file, strerror(-err));
		rep_fail(&rep, "parse", "parser_rejected", -err,
			 "cannot read .upatch");
		goto done;
	}
	if (!upatch_is_unload(&u)) {
		pr_err("upatch unload: %s is a load upatch, not an unload directive; use `shirudo upatch load`",
		       file);
		rep_fail(&rep, "parse", "parser_rejected", 0,
			 "is a LOAD upatch");
		goto done;
	}
	/*
	 * The target's name and the payload it is expected to carry are the
	 * directive's signed sections; the header's name must be the same,
	 * since status and the package tooling read it.
	 */
	if (!upatch_name_signed(&u) || !upatch_signed_unload_payload(&u)) {
		pr_err("upatch unload: the target of %s is not signature-covered or differs from the header; rebuild the directive",
		       rep.path);
		rep_fail(&rep, "parse", "parser_rejected", 0,
			 "directive target not signed");
		goto done;
	}
	upatch_header_name(&u, name);
	memcpy(payload, upatch_signed_unload_payload(&u), sizeof(payload));
	rep.name = name;
	hex_encode(payload, sizeof(payload), rep.payload_hex);

	if (!upatch_name_valid(name)) {
		pr_err("upatch unload: refusing unsafe upatch name '%s'", name);
		rep_fail(&rep, "parse", "parser_rejected", 0,
			 "unsafe upatch name");
		goto done;
	}
	if (strsprintf(persisted, sizeof(persisted), "%s/%s.upatch",
		       UPATCHES_DIR, name) < 0)
		goto done;

	if (!args->skip_preflight &&
	    upatch_preflight("upatch unload", args->expect_chain, &rep) != 0) {
		if (!rep.category)
			rep_fail(&rep, "pre_flight", "tampered", EPERM,
				 "pre-flight check failed");
		goto done;
	}

	if (eventlog_room(&rep, "unload") != 0)
		goto done;

	lock = eventlog_lock();
	if (lock < 0) {
		pr_err("upatch unload: cannot take the register lock: %s (category: tpm_error); nothing detached",
		       strerror(-lock));
		rep_fail(&rep, "tpm_extend", "tpm_error", -lock,
			 "cannot take the register lock");
		goto done;
	}
	if (undo_unmeasured(&rep, "unload", NULL))
		goto done;
	/* A bad signature fails here, before anything is removed. */
	if (upatch_apply(&u, file, true, &rep, -1, NULL, NULL) != 0) {
		pr_err("upatch unload: signature verification failed; refusing");
		goto done;
	}
	if (u.hdr.type == UPATCH_TYPE_JAVA) {
		ret = java_unload_locked(name, payload, persisted, &rep);
		goto done;
	}

	/*
	 * The live value is the xattr bpf2 guards; the expected one is
	 * signed, so a directive detaches the upatch its signer made it
	 * for and nothing else. A pin whose value cannot be read is refused;
	 * no pin at all is the already-unloaded case below.
	 */
	{
		__u8 live[UPATCH_PAYLOAD_HASH_LEN];
		int xrc;

		xrc = upatch_pin_payload(name, live);
		if (xrc == 0) {
			if (memneq_explicit(live, payload, sizeof(payload))) {
				pr_err("upatch unload: refused (category: payload_mismatch): the upatch loaded under '%s' is not what the directive expects",
				       name);
				rep_fail(&rep, "pin", "payload_mismatch", EPERM,
					 "loaded payload does not match directive");
				goto done;
			}
			pr_info("upatch unload: %s carries the directive's payload",
				name);
		} else if (xrc != -ENOENT) {
			pr_err("upatch unload: cannot read the payload recorded for '%s': %s; refusing",
			       name, strerror(-xrc));
			rep_fail(&rep, "pin", "payload_mismatch", -xrc,
				 "payload xattr unreadable");
			goto done;
		}
	}

	/*
	 * An archive with no pins is one init could not restore, or one an
	 * interrupted unload left: the directive removes it only when it is
	 * the payload the directive names, as it would its pins.
	 */
	pinned = upatch_pinned(name);
	if (pinned < 0) {
		pr_err("upatch unload: cannot look at the pins of %s: %s; nothing detached",
		       name, strerror(-pinned));
		rep_fail(&rep, "pin", "unknown", -pinned,
			 "pin directory unreadable");
		goto done;
	}
	if (!pinned) {
		struct upatch archived;

		err = upatch_archive_verify(name, payload, &archived);
		if (!err) {
			/* Only its own signed directive unloads a Java upatch. */
			if (archived.hdr.type != UPATCH_TYPE_SIGNED_BPF)
				err = -ESTALE;
			upatch_close(&archived);
		}
		if (!err) {
			if (unlink(persisted) != 0 && errno != ENOENT)
				pr_warn("upatch unload: could not remove %s: %s",
					persisted, strerror(errno));
		} else if (err != -ESTALE || !access(persisted, F_OK)) {
			pr_err("upatch unload: refused (category: payload_mismatch): %s is not the upatch the directive expects, and stays",
			       persisted);
			rep_fail(&rep, "pin", "payload_mismatch",
				 err == -ESTALE ? EPERM : -err,
				 "archived payload does not match directive");
			goto done;
		}
		unrestored_forget("unload", name);
		pr_audit("upatch unload: %s already unloaded (no pin)", name);
		rep.ok = true;
		rep.phase = "done";
		rep.category = "already_unloaded";
		strscpy_literal(rep.message, "already unloaded");
		ret = 0;
		goto done;
	}

	/*
	 * Measured before it happens: a detach the register does not know
	 * is what a caller who stops this process, or the TPM's path, at
	 * the right moment would get. The other way round, a detach that
	 * fails after the event leaves a shield the register says is gone,
	 * which the next status reports and the operator can repeat.
	 */
	err = upatch_chain_event_locked(UPATCH_TYPE_SIGNED_BPF, false, "unload",
					name, payload, NULL, rep.chain_after,
					NULL);
	if (err) {
		rep_fail(&rep, "tpm_extend", chain_event_category(err, false),
			 err, "chain extend failed; nothing detached");
		goto done;
	}

	had_tcx = upatch_tcx_pinned(name);
	err = remove_pin_dir(name);
	if (err) {
		pr_err("upatch unload: measured, but failed to remove the pin for %s: %s; repeat the unload",
		       name, strerror(-err));
		rep_fail(&rep, "pin", "detach_failed", -err,
			 "pin removal failed after the event was measured");
		goto done;
	}
	pr_info("upatch unload: %s detached and unpinned", name);
	if (had_tcx)
		upatch_tcx_arrange();

	if (unlink(persisted) != 0 && errno != ENOENT)
		pr_warn("upatch unload: could not remove %s: %s",
			persisted, strerror(errno));
	rep.ok = true;
	rep.phase = "done";
	rep.tpm_present = rep.chain_after[0] != '\0';
	ret = 0;
done:
	eventlog_unlock(lock);
	if (ret != 0)
		pr_err("upatch unload: %s was not unloaded (phase: %s, category: %s): %s",
		       name[0] ? name : "the directive's upatch",
		       rep.phase ? rep.phase : "?",
		       rep.category ? rep.category : "unknown",
		       rep.message[0] ? rep.message :
		       rep.err ? strerror(rep.err) : "?");
	upatch_close(&u);
	xfree(buf, len + 1);
	if (report)
		report_emit(report, &rep);
	report_free(&rep);
	return ret;
}

static int cmd_upatch_unload(int argc, const char **argv)
{
	struct op_args args = {};
	int err;

	err = parse_op_args(argc, argv, "unload", &upatch_unload_help, &args);
	if (err)
		return err == OPT_DONE ? 0 : err;
	return upatch_unload(&args, -1);
}

/*
 * 1 when name runs: its pins, or the jar of its Java archive installed as
 * archived. A Java archive whose jar is missing or another is purged as an
 * archive alone, as a BPF one without pins is.
 */
static int purge_is_loaded(const char *name, __u32 type)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	int ret;

	if (type != UPATCH_TYPE_JAVA)
		return upatch_pinned(name);
	ret = java_agent_payload(name, payload);
	if (ret == -ESTALE || ret == -ENOENT)
		return 0;
	return ret ? ret : 1;
}

/*
 * The archive of name, open, once it is one a signer can be read from:
 * it parses and its signed name is the one it is filed under.
 * UPATCH_PURGE_NO_ARCHIVE when the name has none.
 */
static int purge_archive_open(const char *persisted, const char *name,
			      struct upatch *u)
{
	char archive_name[UPATCH_NAME_MAX + 1];
	int fd, ret;

	fd = seal_open_read(persisted);
	if (fd == -ENOENT)
		return UPATCH_PURGE_NO_ARCHIVE;
	if (fd < 0)
		return fd;
	ret = upatch_open_fd(fd, u);
	close(fd);
	if (ret)
		return ret;
	upatch_header_name(u, archive_name);
	if (!upatch_name_signed(u) || strcmp(name, archive_name)) {
		upatch_close(u);
		return -EBADMSG;
	}
	return 0;
}

int upatch_purge_check(const char *name)
{
	char persisted[PATH_MAX];
	struct upatch u;
	int lock, ret;

	if (!upatch_name_valid(name))
		return -EINVAL;
	if (strsprintf(persisted, sizeof(persisted), "%s/%s.upatch",
		       UPATCHES_DIR, name) < 0)
		return -ENAMETOOLONG;
	lock = eventlog_lock();
	if (lock < 0)
		return lock;
	ret = purge_archive_open(persisted, name, &u);
	if (!ret) {
		ret = cms_check_signers(upatch_signature(&u),
					u.hdr.signature_len);
		upatch_close(&u);
	}
	eventlog_unlock(lock);
	return ret;
}

/*
 * 1 when something may run under a name whose archive does not say what
 * it is: its pin directory, or a jar. A reboot takes both away.
 */
static int purge_name_runs(const char *name)
{
	char jar[PATH_MAX];
	struct stat st;
	int ret;

	ret = upatch_pinned(name);
	if (ret)
		return ret;
	ret = java_agent_path(name, jar, sizeof(jar));
	if (ret)
		return ret;
	if (!lstat(jar, &st))
		return 1;
	return errno == ENOENT ? 0 : -errno;
}

/*
 * An archive no signer can be read from: err, unless nothing runs under
 * its name, which leaves the revocation nothing to unload.
 */
static int purge_no_signer(const char *name, int err)
{
	int runs = purge_name_runs(name);

	if (runs < 0)
		return runs;
	if (runs)
		return err;
	pr_warn("upatch purge: %s.upatch names no signer: %s", name,
		strerror(-err));
	return UPATCH_PURGE_NO_SIGNER;
}

/*
 * Take name away under the register lock: detach it when it is loaded,
 * then remove its archive. 1 when it detached something. op names what
 * takes it away in the messages, "purge" or "leave".
 */
static int purge_remove_locked(const char *op, const char *name, __u32 type,
			       const __u8 *payload, bool loaded,
			       const char *reason)
{
	char persisted[PATH_MAX];
	bool had_tcx;
	int ret;

	if (strsprintf(persisted, sizeof(persisted), "%s/%s.upatch",
		       UPATCHES_DIR, name) < 0)
		return -ENAMETOOLONG;
	/* As for unload: the event first, then the detach it describes. */
	if (loaded) {
		ret = upatch_chain_event_locked(type, false, op, name,
						payload, reason, NULL, NULL);
		if (ret)
			return ret;
		had_tcx = type != UPATCH_TYPE_JAVA && upatch_tcx_pinned(name);
		ret = type == UPATCH_TYPE_JAVA ? java_agent_retire(name) :
						 remove_pin_dir(name);
		if (ret) {
			pr_err("upatch %s: measured, but failed to remove %s: %s",
			       op, name, strerror(-ret));
			return ret;
		}
		if (had_tcx)
			upatch_tcx_arrange();
	}
	if (unlink(persisted) != 0 && errno != ENOENT) {
		pr_err("upatch %s: could not remove %s: %s", op, persisted,
		       strerror(errno));
		return -errno;
	}
	if (type == UPATCH_TYPE_JAVA)
		java_options_sync(op);
	if (loaded)
		pr_audit("upatch %s: %s detached and its archive removed (reason: %s)",
			 op, name, reason);
	else
		pr_audit("upatch %s: %s archive removed (reason: %s)", op, name,
			 reason);
	return loaded ? 1 : 0;
}

static int upatch_purge_locked(const char *name, const struct cert *signer,
			       const char *reason)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN] = {};
	char persisted[PATH_MAX];
	int loaded, ret;
	struct upatch u;
	__u32 type;

	if (strsprintf(persisted, sizeof(persisted), "%s/%s.upatch",
		       UPATCHES_DIR, name) < 0)
		return -ENAMETOOLONG;
	ret = purge_archive_open(persisted, name, &u);
	if (ret < 0)
		return purge_no_signer(name, ret);
	if (ret)
		return ret;
	ret = cms_signed_by(upatch_signature(&u), u.hdr.signature_len, signer);
	memcpy(payload, u.hdr.payload_sha256, sizeof(payload));
	type = u.hdr.type;
	upatch_close(&u);
	if (ret < 0)
		return purge_no_signer(name, ret);
	if (ret != 1)
		return UPATCH_PURGE_OTHER_SIGNER;
	loaded = purge_is_loaded(name, type);
	if (loaded < 0)
		return loaded;
	return purge_remove_locked("purge", name, type, payload, loaded,
				   reason);
}

/*
 * Under the register lock from the archive read to its unlink, as a
 * load and an unload hold it, so that a load of the name that takes the
 * lock after the purge's event is not the one the purge then removes,
 * and with the signer checked on what that read finds. An upgrade may
 * have replaced the archive since the directory scan.
 */
int upatch_purge(const char *name, const struct cert *signer,
		 const char *reason)
{
	int lock, ret;

	if (!upatch_name_valid(name))
		return -EINVAL;
	lock = eventlog_lock();
	if (lock < 0) {
		pr_err("upatch purge: cannot take the register lock: %s (category: tpm_error); nothing measured or detached",
		       strerror(-lock));
		return lock;
	}
	ret = upatch_purge_locked(name, signer, reason);
	eventlog_unlock(lock);
	return ret;
}

int upatch_leave(const char *name, __u32 type,
		 const __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	bool loaded = false;
	int lock, ret;

	if (!upatch_name_valid(name))
		return -EINVAL;
	lock = eventlog_lock();
	if (lock < 0) {
		pr_err("upatch leave: cannot take the register lock: %s (category: tpm_error); nothing measured or detached",
		       strerror(-lock));
		return lock;
	}
	ret = undo_unmeasured(NULL, "leave", NULL);
	if (!ret) {
		ret = upatch_loaded_as(name, type, payload);
		loaded = ret == 1;
	}
	/*
	 * An archive the eventlog records as loaded comes back at the next
	 * boot, on a node that has left the tree by then.
	 */
	if (!ret)
		ret = upatch_archived_as(name, payload);
	if (ret == 1)
		ret = purge_remove_locked("leave", name, type, payload, loaded,
					  "tree_leave");
	eventlog_unlock(lock);
	return ret;
}

/*
 * Package installs take the same path as the upatch commands, and take
 * the payload already loaded under the name for one done.
 */
int upatch_install_fd(const char *path, int fd)
{
	const struct op_args args = {
		.file		= path,
		.skip_preflight	= true,
		.loaded_is_done	= true,
	};

	return upatch_load(&args, fd);
}

int upatch_install(const char *path)
{
	return upatch_install_fd(path, -1);
}

int upatch_remove_fd(const char *path, int fd)
{
	const struct op_args args = {
		.file		= path,
		.skip_preflight	= true,
	};

	return upatch_unload(&args, fd);
}

int upatch_remove(const char *path)
{
	return upatch_remove_fd(path, -1);
}

/*
 * Source lines from a program's BTF line_info. rec_size is the record
 * stride, since the kernel may grow struct bpf_line_info.
 */
struct li_entry {
	const char	*file;	/* into the BTF string section */
	const char	*src;
	__u32		line;
};

static int li_cmp(const void *a, const void *b)
{
	const struct li_entry *x = a, *y = b;
	int c = strcmp(x->file, y->file);

	if (c)
		return c;
	return (x->line > y->line) - (x->line < y->line);
}

/*
 * line_info is in instruction order, so a source line recurs and lines
 * come out of order; a source view wants unique lines sorted by file.
 */
static __u32 li_collect(const struct btf *btf, const void *recs,
			__u32 rec_size, __u32 n, struct li_entry **out)
{
	struct li_entry *e;
	__u32 i, c = 0, k;

	*out = NULL;
	if (!btf || !recs || n == 0 || rec_size < sizeof(struct bpf_line_info))
		return 0;
	e = xmalloc((size_t)n * sizeof(*e));
	if (!e)
		return 0;
	for (i = 0; i < n; i++) {
		const struct bpf_line_info *li = (const void *)
			((const char *)recs + (size_t)i * rec_size);
		const char *src = btf__name_by_offset(btf, li->line_off);
		const char *file = btf__name_by_offset(btf, li->file_name_off);

		if (src) {
			while (*src == ' ' || *src == '\t')
				src++;
		}
		if (!src || !*src)
			continue;
		e[c].file = (file && *file) ? file : "?";
		e[c].src = src;
		e[c].line = BPF_LINE_INFO_LINE_NUM(li->line_col);
		c++;
	}
	if (c == 0) {
		xfree(e, (size_t)n * sizeof(*e));
		return 0;
	}
	qsort(e, c, sizeof(*e), li_cmp);
	for (i = 0, k = 0; i < c; i++) {
		if (k && e[k - 1].line == e[i].line &&
		    strcmp(e[k - 1].file, e[i].file) == 0)
			continue;	/* same source line, different insns */
		e[k++] = e[i];
	}
	*out = e;
	return k;
}

static void dump_line_info_text(struct li_entry *ents, __u32 k)
{
	const char *last = NULL;
	__u32 i;

	if (k == 0) {
		printf("  (no line info)\n");
		return;
	}
	for (i = 0; i < k; i++) {
		if (!last || strcmp(ents[i].file, last) != 0) {
			printf("  %s:\n", ents[i].file);
			last = ents[i].file;
		}
		printf("    %5u: %s\n", ents[i].line, ents[i].src);
	}
}

static void emit_line_info_json(struct json_emit *e,
				struct li_entry *ents, __u32 k)
{
	__u32 i = 0;

	json_arr_open(e, "files");
	while (i < k) {
		const char *path = ents[i].file;
		__u32 j;

		json_obj_open(e);
		json_kv_string(e, "path", path);
		json_arr_open(e, "lines");
		for (j = i; j < k && strcmp(ents[j].file, path) == 0; j++) {
			json_obj_open(e);
			json_kv_int(e, "line", ents[j].line);
			json_kv_string(e, "src", ents[j].src);
			json_obj_close(e);
		}
		json_arr_close(e);
		json_obj_close(e);
		i = j;
	}
	json_arr_close(e);
}

/*
 * What a map shows, printed or as JSON: what its signed decoder returns,
 * in *doc, or the map as read, *doc NULL, when it has none or raw asks
 * for that.
 */
static int map_decode(const struct map_view *v, bool raw, char **doc,
		      size_t *len, size_t *alloc)
{
	int ret;

	*doc = NULL;
	*len = 0;
	*alloc = 0;
	if (raw)
		return 0;
	ret = upatch_decode_map_json(v, doc, len);
	if (ret == -ENODATA)
		return 0;
	if (ret)
		return ret;
	*alloc = *len + 1;
	while (*len && ((*doc)[*len - 1] == '\n' || (*doc)[*len - 1] == '\r'))
		(*len)--;
	return 0;
}

static int emit_map_json(const char *path, const struct map_view *v,
			 const char *doc, size_t len)
{
	struct json_emit e = { .max = JSON_MAX_BYTES };
	int ret;

	if (doc)
		return emit_json_record(path, doc, len);
	/* A line of its own says what it is and where it comes from. */
	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_string(&e, "upatch", v->upatch);
	upatch_maps_emit_json_fields(&e, v);
	json_obj_close(&e);
	ret = e.err ? e.err : emit_json_record(path, e.buf, e.len);
	xfree(e.buf, e.cap);
	return ret;
}

static int show_one_map(const char *upatch, const char *map,
			const struct map_view *v, bool raw, bool json_output,
			const char *json_path)
{
	size_t len, alloc;
	char *doc;
	int err, ret = 0;

	err = map_decode(v, raw, &doc, &len, &alloc);
	if (err) {
		pr_err("upatch map: cannot decode %s/%s: %s", upatch, map,
		       strerror(-err));
		return 1;
	}
	if (json_output) {
		err = emit_map_json(json_path, v, doc, len);
		if (err && json_path) {
			pr_err("upatch map: append JSON to %s: %s", json_path,
			       strerror(-err));
			ret = 1;
		} else if (err) {
			pr_err("upatch map: print JSON: %s", strerror(-err));
			ret = 1;
		}
	} else {
		if (doc)
			ret = upatch_maps_print_decoded(v, doc, len) ? 1 : 0;
		else
			upatch_maps_print_detail(v);
		if (ferror(stdout))
			ret = 1;
	}
	xfree(doc, alloc);
	return ret;
}

static int export_one_map(const char *upatch, const char *map,
			  bool json_output, const char *json_path, bool otel,
			  const struct otel_opts *otel_opts,
			  bool show_full, bool peek, bool raw)
{
	struct map_view v = {};
	__u32 cap = (show_full || json_output || otel) ? 0 :
		MAP_ENTRIES_DEFAULT;
	int err, ret = 0;

	err = upatch_maps_read(upatch, map, cap,
			       peek ? MAP_READ_PEEK : 0, &v);
	if (err == -ENOENT)
		pr_err("upatch map: %s has no map %s", upatch, map);
	else if (err)
		pr_err("upatch map: cannot read %s/%s: %s", upatch, map,
		       strerror(-err));
	if (err) {
		map_view_free(&v);
		return 1;
	}
	if (json_output || !otel)
		ret = show_one_map(upatch, map, &v, raw, json_output,
				   json_path);
	if (otel) {
		__u32 decoder_signal;

		err = upatch_decode_map_signal(&v, &decoder_signal);
		if (err == -ENODATA)
			err = upatch_maps_otel_send(&v, OTEL_AUTO,
						    otel_opts);
		else if (!err)
			err = upatch_maps_otel_send_decoded(&v, decoder_signal,
							    otel_opts);
		if (err) {
			pr_err("upatch map: OTLP export %s/%s: %s", upatch, map,
			       strerror(-err));
			ret = 1;
		}
	}
	map_view_free(&v);
	return ret;
}

/*
 * An OTLP export takes the map_export settings, and the tenant token
 * when tenant.token_file names one.
 */
static int map_export_settings(const struct config *cfg,
			       char token[TENANT_TOKEN_SIZE],
			       struct otel_opts *opts)
{
	if (cfg->map_export_otel_endpoint[0])
		opts->endpoint = cfg->map_export_otel_endpoint;
	opts->allow_insecure = cfg->map_export_otel_insecure;
	opts->retries = cfg->map_export_otel_retries;
	opts->log_record_max_bytes = cfg->map_export_log_record_max_bytes;
	opts->otlp_max_bytes = cfg->map_export_otlp_max_bytes;
	if (cfg->map_export_s3_uri[0])
		opts->s3_uri = cfg->map_export_s3_uri;
	if (otel_tenant_token_load(cfg, "upatch map", token))
		return 1;
	opts->tenant_token = token[0] ? token : NULL;
	return 0;
}

static int map_export_config_load(struct config *cfg)
{
	int err = config_load(cfg);

	if (err) {
		pr_err("upatch map: load export configuration: %s",
		       strerror(-err));
		return 1;
	}
	if (!cfg->map_export_valid) {
		pr_err("upatch map: invalid map_export configuration");
		return 1;
	}
	return 0;
}

static const char *device_links_error(int err)
{
	switch (err) {
	case -ENOENT:
		return "the records of this boot do not hold the upatch";
	case -ESTALE:
		return "its archive is not what was loaded";
	case -EINVAL:
		return "its attach script failed";
	case -EXDEV:
		return "not in the initial network namespace";
	default:
		return strerror(-err);
	}
}

struct links_export_walk {
	const struct otel_opts	*opts;
	bool			failed;
};

/*
 * The log record of a upatch whose attach script names an export
 * function. Pins the records of this boot do not hold are status's to
 * report: nothing vouches for the script behind them, so it does not run.
 */
static int export_links(const char *name, void *ctx)
{
	struct links_export_walk *walk = ctx;
	size_t len = 0;
	char *body = NULL;
	int err;

	err = upatch_links_export(name, walk->opts->log_record_max_bytes, &body,
				  &len);
	if (err == -ENODATA || err == -ENOENT)
		return 0;
	if (err) {
		pr_err("upatch map: the link record of %s is not exported: %s",
		       name, device_links_error(err));
		walk->failed = true;
		return 0;
	}
	err = upatch_links_otel_send(name, body, len, walk->opts);
	xfree(body, len + 1);
	if (err) {
		pr_err("upatch map: OTLP export of the link record of %s: %s",
		       name, strerror(-err));
		walk->failed = true;
	}
	return 0;
}

/* After the maps of an export of everything: 0, or 1 when a record failed. */
static int export_all_links(const struct otel_opts *opts)
{
	struct links_export_walk walk = { .opts = opts };
	int err;

	err = upatch_each_pinned(export_links, &walk);
	if (err < 0) {
		pr_err("upatch map: cannot read the loaded upatches: %s", strerror(-err));
		return 1;
	}
	return walk.failed;
}

static int cmd_upatch_map(int argc, const char **argv)
{
	struct config export_cfg __cleanup(config_clear) = {};
	char tenant_token[TENANT_TOKEN_SIZE] __sensitive
		__cleanup(otel_tenant_token_wipe) = {};
	struct map_summary *list = NULL;
	struct otel_opts otel_opts = {
		.retries = 3,
	};
	const char *upatch = NULL, *map = NULL, *json_path = NULL;
	bool all = false, json_output = false, show_full = false;
	bool otel = false, peek = false, raw = false;
	struct opt_parser p;
	int ret = 0, opt;
	size_t n = 0;

	OPT_INIT(&p, "upatch map", upatch_map_opts, &upatch_map_help, argc,
		 argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case UPATCH_MAP_ALL:
			all = true;
			break;
		case UPATCH_MAP_JSON:
			json_output = true;
			json_path = p.value;
			break;
		case UPATCH_MAP_SHOW_FULL:
			show_full = true;
			break;
		case UPATCH_MAP_PEEK:
			peek = true;
			break;
		case UPATCH_MAP_RAW:
			raw = true;
			break;
		case UPATCH_MAP_OTEL:
			otel = true;
			break;
		case OPT_ARG:
			if (map) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			if (upatch)
				map = p.value;
			else
				upatch = p.value;
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (all) {
		if (map_export_config_load(&export_cfg))
			return 1;
		if (!json_output && export_cfg.map_export_json_path[0]) {
			json_path = export_cfg.map_export_json_path;
			json_output = true;
		}
		if (!otel && export_cfg.map_export_otel_endpoint[0])
			otel = true;
		if (otel && map_export_settings(&export_cfg, tenant_token,
						&otel_opts))
			return 1;
	}

	/*
	 * A serializer hands each record to one reader. Only an export takes
	 * them, so that a look at a map leaves them to the export timer.
	 */
	if (!all && !json_path && !otel)
		peek = true;

	if (all && (upatch || map)) {
		opt_usage(&p, "--all does not accept positional arguments");
		return EXIT_USAGE;
	}
	if (otel && !all && (!upatch || !map)) {
		opt_usage(&p, "--otel requires <upatch> and <map>");
		return EXIT_USAGE;
	}
	if (raw && (!map || otel)) {
		opt_usage(&p, "--raw requires <upatch> and <map>, and no --otel");
		return EXIT_USAGE;
	}
	if (upatch) {
		int loaded;

		if (!upatch_name_valid(upatch)) {
			opt_usage(&p, "invalid upatch name '%s'", upatch);
			return EXIT_USAGE;
		}
		/* A Java upatch is loaded with no pins, and has no maps. */
		loaded = upatch_pinned(upatch);
		if (!loaded && java_agent_loaded(upatch))
			loaded = 1;
		if (loaded < 0) {
			pr_err("upatch map: cannot read the pins of %s: %s",
			       upatch, strerror(-loaded));
			return 1;
		}
		if (!loaded) {
			pr_err("upatch map: %s is not loaded", upatch);
			return 1;
		}
	}
	if (upatch && map) {
		/* --all loaded the configuration above; one map loads it here. */
		if (otel && (map_export_config_load(&export_cfg) ||
			     map_export_settings(&export_cfg, tenant_token,
						 &otel_opts)))
			return 1;
		return export_one_map(upatch, map, json_output, json_path, otel,
				      &otel_opts, show_full, peek, raw);
	}

	if (all) {
		size_t k;

		upatch_maps_list_all(&list, &n);
		for (k = 0; k < n; k++) {
			if (export_one_map(list[k].upatch, list[k].name,
					   json_output, json_path, otel,
					   &otel_opts, show_full, peek, false) != 0)
				ret = 1;
		}
		map_summary_free(list, n);
		if (otel && export_all_links(&otel_opts))
			ret = 1;
		return ret;
	}

	if (upatch) {
		upatch_maps_list_one(upatch, &list, &n);
	} else {
		upatch_maps_list_all(&list, &n);
	}

	if (json_output) {
		struct json_emit e = { .max = JSON_MAX_BYTES };
		size_t k;

		json_obj_open(&e);
		json_kv_int(&e, "schema", 1);
		json_arr_open(&e, "maps");
		for (k = 0; k < n; k++) {
			json_obj_open(&e);
			json_kv_string(&e, "upatch", list[k].upatch);
			json_kv_string(&e, "name", list[k].name);
			json_kv_string(&e, "type",
				       list[k].type_name);
			json_kv_int(&e, "max_entries",
				    list[k].max_entries);
			if (list[k].n_cpus > 1)
				json_kv_int(&e, "n_cpus",
					    list[k].n_cpus);
			json_obj_close(&e);
		}
		json_arr_close(&e);
		json_obj_close(&e);
		if (e.err) {
			pr_err("upatch map: cannot encode the JSON: %s",
			       strerror(-e.err));
			ret = 1;
		} else {
			int err = emit_json_record(json_path, e.buf, e.len);

			if (err) {
				if (json_path)
					pr_err("upatch map: append JSON to %s: %s",
					       json_path, strerror(-err));
				else
					pr_err("upatch map: print JSON: %s",
					       strerror(-err));
				ret = 1;
			}
		}
		xfree(e.buf, e.cap);
	} else {
		upatch_maps_print_summary(list, n);
	}
	map_summary_free(list, n);
	return ret;
}

struct upatch_get_ctx {
	const char	*upatch;
	__u32		prog_id;
	char		location[160];
	char		loaded_at[32];
	char		payload[65];
	int		missed_ret;	/* of upatch_each_link_misses() */
	__u64		missed;		/* the sum over progs */
	__u32		nr_counted;	/* progs that count missed runs */
	struct upatch_link_misses *progs;	/* every link */
	__u32		nr_progs;
	__u32		progs_cap;
	struct li_entry	*ents;	/* sorted unique source lines */
	__u32		n_ents;
	__u32		n_recs;	/* raw line_info record count, for free() */
	struct btf	*btf;
	bool		device_progs;
	bool		file_progs;
	int		links_ret;	/* of upatch_device_links() */
	struct upatch_link_table links;
};

static void upatch_get_ctx_free(struct upatch_get_ctx *c)
{
	upatch_link_table_free(&c->links);
	xfree(c->progs, (size_t)c->progs_cap * sizeof(*c->progs));
	c->progs = NULL;
	c->nr_progs = 0;
	c->progs_cap = 0;
	xfree(c->ents, (size_t)c->n_recs * sizeof(*c->ents));
	btf__free(c->btf);
	c->ents = NULL;
	c->btf = NULL;
}

static int keep_link_misses(const struct upatch_link_misses *m, void *ctx)
{
	struct upatch_get_ctx *c = ctx;
	struct upatch_link_misses *grown;
	__u32 cap;

	if (c->nr_progs == c->progs_cap) {
		cap = c->progs_cap ? 2 * c->progs_cap : 4;
		grown = xreallocarray(c->progs, c->progs_cap, cap, sizeof(*grown));
		if (!grown)
			return -ENOMEM;
		c->progs = grown;
		c->progs_cap = cap;
	}
	c->progs[c->nr_progs++] = *m;
	c->missed += m->missed;
	c->nr_counted += m->counted;
	return 0;
}

/* Missing line_info is not a failure: the rest of the get still renders. */
static int upatch_get_collect(const char *want, struct upatch_get_ctx *c)
{
	struct bpf_prog_info info = {};
	struct btf *vbtf = NULL;
	void *recs = NULL;
	size_t recs_sz = 0;
	__u32 len, nr, rec_size, btf_id;
	int prog_fd = -1, ret = 0;

	c->upatch = want;
	c->ents = NULL;
	c->n_ents = 0;
	c->n_recs = 0;
	c->btf = NULL;
	c->location[0] = '\0';
	c->loaded_at[0] = '\0';
	c->payload[0] = '\0';
	c->prog_id = 0;
	c->missed_ret = 0;
	c->missed = 0;
	c->nr_counted = 0;
	c->progs = NULL;
	c->nr_progs = 0;
	c->progs_cap = 0;

	/* A upatch of serializers alone has no attach program to describe. */
	ret = upatch_first_prog_id(want, &c->prog_id);
	if (ret && ret != -ENOENT)
		return ret;
	upatch_loaded_at(want, c->loaded_at, sizeof(c->loaded_at));
	upatch_payload_sha256(want, c->payload, sizeof(c->payload));

	if (!c->prog_id)
		return 0;
	vbtf = btf__load_vmlinux_btf();
	if (upatch_resolve_location(vbtf, want, c->location,
				    sizeof(c->location)))
		strscpy_literal(c->location, "?");
	c->missed_ret = upatch_each_link_misses(vbtf, want, keep_link_misses, c);
	btf__free(vbtf);

	prog_fd = bpf_prog_get_fd_by_id(c->prog_id);
	if (prog_fd < 0)
		return -errno;
	len = sizeof(info);
	if (bpf_prog_get_info_by_fd(prog_fd, &info, &len) != 0) {
		ret = -errno;
		close(prog_fd);
		return ret;
	}
	nr = info.nr_line_info;
	rec_size = info.line_info_rec_size;
	btf_id = info.btf_id;
	if (nr == 0 || btf_id == 0 || rec_size == 0) {
		close(prog_fd);
		return 0;	/* no source -- still a usable get */
	}
	recs_sz = (size_t)nr * rec_size;
	recs = xmalloc(recs_sz);
	if (!recs) {
		close(prog_fd);
		return -ENOMEM;
	}
	memset(&info, 0, sizeof(info));
	info.nr_line_info = nr;
	info.line_info_rec_size = rec_size;
	info.line_info = ptr_to_u64(recs);
	len = sizeof(info);
	if (bpf_prog_get_info_by_fd(prog_fd, &info, &len) != 0) {
		ret = -errno;
		xfree(recs, recs_sz);
		close(prog_fd);
		return ret;
	}
	close(prog_fd);
	c->btf = btf__load_from_kernel_by_id(btf_id);
	if (!c->btf) {
		xfree(recs, recs_sz);
		return -errno;
	}
	c->n_recs = nr;
	c->n_ents = li_collect(c->btf, recs, rec_size, nr, &c->ents);
	xfree(recs, recs_sz);
	return 0;
}

static void get_device_links(struct upatch_get_ctx *c)
{
	struct upatch_pins pins;

	c->links_ret = upatch_pins_read(c->upatch, &pins);
	c->device_progs = c->links_ret || pins.nr_dev_progs > pins.nr_file_progs;
	c->file_progs = !c->links_ret && pins.nr_file_progs;
	if (!c->links_ret && pins.nr_dev_progs)
		c->links_ret = upatch_device_links(c->upatch, &c->links);
}

static const char *device_link_name(const struct upatch_device_link *link)
{
	if (link->device)
		return link->device;
	return link->state == UPATCH_LINK_AWAY ? "none" : "?";
}

static void render_device_links_text(const struct upatch_get_ctx *c)
{
	size_t program = NAME_COLUMN_MIN, section = strlen("SECTION");
	size_t device = strlen("DEVICE");
	char position[16];
	__u32 i;

	if (!c->device_progs)
		return;
	printf("\nDevice links (%u):\n",
	       c->links_ret ? 0 : upatch_link_table_count(&c->links, false));
	if (c->links_ret) {
		printf("  unavailable: %s\n", device_links_error(c->links_ret));
		return;
	}
	if (!upatch_link_table_count(&c->links, false)) {
		printf("  none\n");
		return;
	}
	for (i = 0; i < c->links.nr; i++) {
		const struct upatch_device_link *link = &c->links.rows[i];

		if (link->in_file)
			continue;
		program = max(program, strlen(link->program));
		section = max(section, strlen(link->section));
		device = max(device, strlen(device_link_name(link)));
	}
	printf("  %-*s  %-*s  %-*s  %-10s  %-9s  %-8s  %s\n", (int)program,
	       "PROGRAM", (int)section, "SECTION", (int)device, "DEVICE",
	       "IFINDEX", "STATE", "POSITION", "REASON");
	for (i = 0; i < c->links.nr; i++) {
		const struct upatch_device_link *link = &c->links.rows[i];

		if (link->in_file)
			continue;
		if (!link->position ||
		    strsprintf(position, sizeof(position), "%u", link->position) < 0)
			strscpy_literal(position, "none");
		printf("  %-*s  ", (int)program, link->program);
		fputs_sanitized(link->section, stdout);
		printf("%*s  ", (int)(section - strlen(link->section)), "");
		fputs_sanitized(device_link_name(link), stdout);
		printf("%*s  %-10u  %-9s  %-8s  %s\n",
		       (int)(device - strlen(device_link_name(link))), "",
		       link->ifindex, upatch_link_state_name(link->state),
		       position, link->reason ? link->reason : "none");
	}
}

static const char *text_or_unknown(const char *text)
{
	return text ? text : "?";
}

/* The widest columns last but for the reason, which is a sentence. */
static void render_file_links_text(const struct upatch_get_ctx *c)
{
	size_t program = NAME_COLUMN_MIN, section = strlen("SECTION");
	size_t id = strlen("BUILD ID"), file = strlen("FILE");
	__u32 i;

	if (!c->file_progs)
		return;
	printf("\nUprobe links (%u):\n",
	       c->links_ret ? 0 : upatch_link_table_count(&c->links, true));
	if (c->links_ret) {
		printf("  unavailable: %s\n", device_links_error(c->links_ret));
		return;
	}
	if (!upatch_link_table_count(&c->links, true)) {
		printf("  none\n");
		return;
	}
	for (i = 0; i < c->links.nr; i++) {
		const struct upatch_device_link *link = &c->links.rows[i];

		if (!link->in_file)
			continue;
		program = max(program, strlen(text_or_unknown(link->program)));
		section = max(section, strlen(text_or_unknown(link->section)));
		id = max(id, strlen(text_or_unknown(link->build_id)));
		file = max(file, strlen(text_or_unknown(link->file)));
	}
	printf("  %-*s  %-*s  %-10s  %-18s  %-9s  %-*s  %-*s  %s\n", (int)program,
	       "PROGRAM", (int)section, "SECTION", "OFFSET", "COOKIE", "STATE",
	       (int)id, "BUILD ID", (int)file, "FILE", "REASON");
	for (i = 0; i < c->links.nr; i++) {
		const struct upatch_device_link *link = &c->links.rows[i];
		const char *path = text_or_unknown(link->file);
		const char *sec = text_or_unknown(link->section);

		if (!link->in_file)
			continue;
		printf("  %-*s  ", (int)program, text_or_unknown(link->program));
		fputs_sanitized(sec, stdout);
		printf("%*s  0x%-8x  0x%-16llx  %-9s  %-*s  ",
		       (int)(section - strlen(sec)), "", link->offset, link->cookie,
		       upatch_link_state_name(link->state), (int)id,
		       text_or_unknown(link->build_id));
		fputs_sanitized(path, stdout);
		printf("%*s  %s\n", (int)(file - strlen(path)), "",
		       link->reason ? link->reason : "none");
	}
}

static void emit_links_json(struct json_emit *e, const struct upatch_get_ctx *c,
			    const char *key, bool in_file)
{
	__u32 i;

	json_arr_open(e, key);
	for (i = 0; i < c->links.nr; i++) {
		if (c->links.rows[i].in_file == in_file)
			upatch_link_emit_json(e, &c->links.rows[i], false);
	}
	json_arr_close(e);
}

static void emit_device_links_json(struct json_emit *e,
				   const struct upatch_get_ctx *c)
{
	if (c->links_ret) {
		json_kv_null(e, "links");
		json_kv_null(e, "uprobe_links");
		json_kv_string(e, "links_error", device_links_error(c->links_ret));
		return;
	}
	emit_links_json(e, c, "links", false);
	emit_links_json(e, c, "uprobe_links", true);
	json_kv_null(e, "links_error");
}

/* One map of the upatch and what a peek at it read. */
struct get_map_row {
	const struct map_summary *m;
	int		err;
	bool		counted;	/* read entry by entry */
	struct map_view	v;
};

static void get_map_rows(const struct upatch_get_ctx *c,
			 const struct map_summary *maps, size_t nm,
			 __u32 map_cap, struct get_map_row *rows)
{
	size_t k;

	for (k = 0; k < nm; k++) {
		struct get_map_row *r = &rows[k];

		r->m = &maps[k];
		r->err = upatch_maps_read(c->upatch, maps[k].name, map_cap,
					  MAP_READ_PEEK, &r->v);
		r->counted = !r->err && !r->v.serialized && !r->v.skipped;
	}
}

static void get_map_rows_free(struct get_map_row *rows, size_t nm)
{
	size_t k;

	for (k = 0; rows && k < nm; k++)
		map_view_free(&rows[k].v);
	xfree(rows, nm * sizeof(*rows));
}

static void render_maps_text(const struct get_map_row *rows, size_t nm)
{
	size_t w_name = NAME_COLUMN_MIN, w_type = strlen("TYPE"), k;
	char entries[16];

	printf("\nMaps (%zu):\n", nm);
	if (!nm) {
		printf("  none\n");
		return;
	}
	for (k = 0; k < nm; k++) {
		w_name = max(w_name, strlen(rows[k].m->name));
		w_type = max(w_type, strlen(rows[k].m->type_name));
	}
	printf("  %-*s  %-*s  %-11s  %s\n", (int)w_name, "NAME", (int)w_type,
	       "TYPE", "MAX ENTRIES", "ENTRIES");
	for (k = 0; k < nm; k++) {
		if (rows[k].err)
			strscpy_literal(entries, "?");
		else if (!rows[k].counted)
			strscpy_literal(entries, "none");
		else if (strsprintf(entries, sizeof(entries), "%u%s",
				    rows[k].v.n_entries,
				    rows[k].v.truncated ? "+" : "") < 0)
			strscpy_literal(entries, "?");
		printf("  %-*s  %-*s  %-11u  %s\n", (int)w_name,
		       rows[k].m->name, (int)w_type, rows[k].m->type_name,
		       rows[k].m->max_entries, entries);
	}
}

static void render_programs_text(const struct upatch_get_ctx *c)
{
	size_t width = NAME_COLUMN_MIN;
	char missed[24];
	__u32 i;

	printf("\nPrograms (%u):\n", c->missed_ret ? 0 : c->nr_progs);
	if (c->missed_ret) {
		printf("  unavailable: %s\n", strerror(-c->missed_ret));
		return;
	}
	if (!c->nr_progs) {
		printf("  none\n");
		return;
	}
	for (i = 0; i < c->nr_progs; i++)
		width = max(width, strlen(c->progs[i].location));
	printf("  %-*s  %-10s  %s\n", (int)width, "LOCATION", "PROGRAM ID",
	       "MISSED");
	for (i = 0; i < c->nr_progs; i++) {
		const struct upatch_link_misses *m = &c->progs[i];

		if (!m->counted)
			strscpy_literal(missed, "none");
		else if (strsprintf(missed, sizeof(missed), "%llu",
				    m->missed) < 0)
			strscpy_literal(missed, "?");
		printf("  %-*s  %-10u  %s\n", (int)width,
		       m->location[0] ? m->location : "?", m->prog_id, missed);
	}
}

static void render_get_text(const struct upatch_get_ctx *c,
			    const struct get_map_row *rows, size_t nm,
			    bool source)
{
	__s64 age = c->loaded_at[0] ? upatch_age_sec(c->loaded_at) : -1;
	char age_s[16];

	printf("%-22s %s\n", "Name:", c->upatch);
	printf("%-22s %s\n", "Location:", c->prog_id ? c->location : "none");
	if (c->prog_id)
		printf("%-22s %u\n", "Program ID:", c->prog_id);
	else
		printf("%-22s none\n", "Program ID:");
	printf("%-22s %s\n", "Loaded at:",
	       c->loaded_at[0] ? c->loaded_at : "?");
	if (age < 0 || format_duration((long)age, age_s, sizeof(age_s)))
		strscpy_literal(age_s, "?");
	printf("%-22s %s\n", "Age:", age_s);
	printf("%-22s %s\n", "Payload sha256:",
	       c->payload[0] ? c->payload : "?");
	if (c->missed_ret)
		printf("%-22s ?\n", "Missed runs:");
	else if (!c->nr_counted)
		printf("%-22s none\n", "Missed runs:");
	else
		printf("%-22s %llu\n", "Missed runs:", c->missed);

	render_programs_text(c);
	render_device_links_text(c);
	render_file_links_text(c);
	render_maps_text(rows, nm);
	if (!source)
		return;
	printf("\nSource:\n");
	if (!c->prog_id)
		printf("  none\n");
	else if (c->n_ents == 0)
		printf("  none: built without clang -g\n");
	else
		dump_line_info_text(c->ents, c->n_ents);
}

static void emit_programs_json(struct json_emit *e,
			       const struct upatch_get_ctx *c)
{
	__u32 i;

	if (!c->missed_ret && c->nr_counted)
		json_kv_u64(e, "missed_runs", c->missed);
	else
		json_kv_null(e, "missed_runs");
	json_arr_open(e, "programs");
	for (i = 0; !c->missed_ret && i < c->nr_progs; i++) {
		const struct upatch_link_misses *m = &c->progs[i];

		json_obj_open(e);
		if (m->location[0])
			json_kv_string(e, "location", m->location);
		else
			json_kv_null(e, "location");
		json_kv_int(e, "program_id", m->prog_id);
		if (m->counted)
			json_kv_u64(e, "missed_runs", m->missed);
		else
			json_kv_null(e, "missed_runs");
		json_obj_close(e);
	}
	json_arr_close(e);
}

static int render_get_json(const struct upatch_get_ctx *c,
			   const struct get_map_row *rows, size_t nm)
{
	struct json_emit e = { .max = JSON_MAX_BYTES };
	__s64 age = c->loaded_at[0] ? upatch_age_sec(c->loaded_at) : -1;
	size_t k;
	int ret = 0;

	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_obj_open_key(&e, "upatch");
	json_kv_string(&e, "name", c->upatch);
	if (c->prog_id) {
		json_kv_string(&e, "location", c->location);
		json_kv_int(&e, "program_id", c->prog_id);
	} else {
		json_kv_null(&e, "location");
		json_kv_null(&e, "program_id");
	}
	if (c->loaded_at[0])
		json_kv_string(&e, "loaded_at", c->loaded_at);
	else
		json_kv_null(&e, "loaded_at");
	if (age >= 0)
		json_kv_int(&e, "age_sec", age);
	else
		json_kv_null(&e, "age_sec");
	if (c->payload[0])
		json_kv_string(&e, "payload_sha256", c->payload);
	else
		json_kv_null(&e, "payload_sha256");
	emit_programs_json(&e, c);
	emit_device_links_json(&e, c);
	json_obj_open_key(&e, "source");
	emit_line_info_json(&e, c->ents, c->n_ents);
	json_obj_close(&e);
	json_arr_open(&e, "maps");
	for (k = 0; k < nm; k++) {
		if (!rows[k].err) {
			upatch_maps_emit_json_object(&e, &rows[k].v);
			continue;
		}
		json_obj_open(&e);
		json_kv_string(&e, "name", rows[k].m->name);
		json_kv_string(&e, "type", rows[k].m->type_name);
		json_kv_int(&e, "max_entries", rows[k].m->max_entries);
		json_kv_string(&e, "error", strerror(-rows[k].err));
		json_obj_close(&e);
	}
	json_arr_close(&e);
	json_obj_close(&e);	/* upatch */
	json_obj_close(&e);	/* root */
	if (e.err) {
		pr_err("upatch get: cannot encode the JSON: %s",
		       strerror(-e.err));
		ret = 1;
	} else {
		printf("%s\n", e.buf);
	}
	xfree(e.buf, e.cap);
	return ret;
}

static int cmd_upatch_get(int argc, const char **argv)
{
	struct map_summary *maps = NULL;
	struct upatch_get_ctx ctx = {};
	struct get_map_row *rows;
	const char *want = NULL;
	bool json = false, show_full = false, source = false;
	struct opt_parser p;
	size_t nm = 0;
	__u32 map_cap;
	int ret, opt;

	OPT_INIT(&p, "upatch get", upatch_get_opts, &upatch_get_help, argc,
		 argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case UPATCH_GET_JSON:
			json = true;
			break;
		case UPATCH_GET_SHOW_FULL:
			show_full = true;
			break;
		case UPATCH_GET_SOURCE:
			source = true;
			break;
		case OPT_ARG:
			if (want) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			want = p.value;
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (!want) {
		opt_usage(&p, "takes <name>");
		return EXIT_USAGE;
	}
	if (!upatch_name_valid(want)) {
		opt_usage(&p, "invalid name '%s'", want);
		return EXIT_USAGE;
	}

	ret = upatch_pinned(want);
	if (ret <= 0) {
		if (ret)
			pr_err("upatch get: cannot read the pins of %s: %s",
			       want, strerror(-ret));
		else
			pr_err("upatch get: %s is not loaded", want);
		return 1;
	}
	ret = upatch_get_collect(want, &ctx);
	if (ret != 0) {
		pr_err("upatch get: cannot read %s: %s", want, strerror(-ret));
		upatch_get_ctx_free(&ctx);
		return 1;
	}
	get_device_links(&ctx);
	upatch_maps_list_one(want, &maps, &nm);
	map_cap = show_full ? 0 : MAP_ENTRIES_DEFAULT;
	rows = nm ? xcalloc(nm, sizeof(*rows)) : NULL;
	if (nm && !rows) {
		pr_err("upatch get: out of memory");
		ret = 1;
	} else {
		get_map_rows(&ctx, maps, nm, map_cap, rows);
		if (json) {
			ret = render_get_json(&ctx, rows, nm);
		} else {
			render_get_text(&ctx, rows, nm, source);
			ret = ferror(stdout) ? 1 : 0;
		}
	}

	get_map_rows_free(rows, nm);
	map_summary_free(maps, nm);
	upatch_get_ctx_free(&ctx);
	return ret;
}

enum upatch_plan_opt {
	UPATCH_PLAN_JSON,
	UPATCH_PLAN_RECORD,
};

static const struct opt_spec upatch_plan_opts[] = {
	[UPATCH_PLAN_JSON] = { "--json", 0, 0, NULL,
		"print one JSON document" },
	[UPATCH_PLAN_RECORD] = { "--record", 0, 0, "<path>",
		"write what the script read of the node to a file" },
};

static const struct help_section upatch_plan_sections[] = {
	HELP_OPTIONS("options:", upatch_plan_opts),
};

static const struct help upatch_plan_help = {
	.usage   = "shirudo upatch plan <name> [--record <path>] [--json]",
	.summary = "Run the attach script of a loaded upatch and print the plan it\n"
		   "returns for the node as it is: the links on devices and into\n"
		   "files, the map entries, the maps the plan owns and the policy\n"
		   "labels. The command changes no link, no map and no label. With\n"
		   "--record it also writes a recording of what the script read of\n"
		   "the node, the answers to its dumps and the build IDs of files,\n"
		   "which `shirudo upatch replay` runs a script over on another\n"
		   "machine (target).",
	.sections   = upatch_plan_sections,
	.n_sections = ARRAY_SIZE(upatch_plan_sections),
	.footer  =
"Examples:\n"
"  shirudo upatch plan app-sandbox\n"
"  shirudo upatch plan app-sandbox --json\n"
"  shirudo upatch plan app-sandbox --record app-sandbox.rec",
};

static const char *plan_error(int err)
{
	if (err == -ENODATA)
		return "it has no attach script";
	return device_links_error(err);
}

static int plan_write_recording(struct attach_recorder *recorder,
				const char *path)
{
	struct seal_output out;
	const __u8 *bytes;
	size_t len;
	int ret;

	ret = attach_recorder_bytes(recorder, &bytes, &len);
	if (ret) {
		pr_err("upatch plan: cannot keep what the run read as a recording: %s",
		       strerror(-ret));
		return ret;
	}
	ret = seal_output_create(&out, path, 0600);
	if (!ret)
		ret = seal_output_commit_bytes(&out, bytes, len);
	if (ret)
		pr_err("upatch plan: cannot write the recording to %s: %s",
		       path, strerror(-ret));
	return ret;
}

static int plan_print_json(const char *name,
			   const struct upatch_planned *planned)
{
	struct json_emit e = { .max = JSON_MAX_BYTES };
	int ret;

	json_obj_open(&e);
	json_kv_int(&e, "schema", 1);
	json_kv_string(&e, "name", name);
	json_kv_string(&e, "payload_sha256", planned->payload_hex);
	attach_plan_emit(&e, &planned->script.script, &planned->plan);
	json_obj_close(&e);
	ret = e.err;
	if (ret)
		pr_err("upatch plan: cannot encode the JSON: %s",
		       strerror(-ret));
	else
		puts(e.buf);
	xfree(e.buf, e.cap);
	return ret;
}

static void plan_print_text(const char *name,
			    const struct upatch_planned *planned)
{
	printf("%-22s %s\n", "Name:", name);
	printf("%-22s %s\n", "Payload sha256:", planned->payload_hex);
	attach_plan_print(stdout, &planned->script.script, &planned->plan);
}

static int cmd_upatch_plan(int argc, const char **argv)
{
	const char *want = NULL, *record = NULL;
	struct attach_recorder recorder = {};
	struct upatch_planned planned;
	struct opt_parser p;
	bool json = false;
	int ret, opt;

	OPT_INIT(&p, "upatch plan", upatch_plan_opts, &upatch_plan_help, argc,
		 argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case UPATCH_PLAN_JSON:
			json = true;
			break;
		case UPATCH_PLAN_RECORD:
			record = p.value;
			break;
		case OPT_ARG:
			if (want) {
				opt_usage(&p, "unexpected argument '%s'",
					  p.value);
				return EXIT_USAGE;
			}
			want = p.value;
			break;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (!want) {
		opt_usage(&p, "takes <name>");
		return EXIT_USAGE;
	}
	if (!upatch_name_valid(want)) {
		opt_usage(&p, "invalid name '%s'", want);
		return EXIT_USAGE;
	}

	ret = upatch_plan_read(want, record ? &recorder : NULL, &planned);
	if (ret)
		pr_err("upatch plan: cannot read the plan of %s: %s", want,
		       plan_error(ret));
	/* What a script that failed read is what its author needs to see why. */
	if (record && planned.ran && plan_write_recording(&recorder, record))
		ret = ret ? ret : -EIO;
	if (!ret && json)
		ret = plan_print_json(want, &planned);
	else if (!ret)
		plan_print_text(want, &planned);
	attach_recorder_free(&recorder);
	upatch_planned_free(&planned);
	return ret ? 1 : 0;
}

enum upatch_reconcile_opt {
	UPATCH_RECONCILE_REPORT,
};

static const struct opt_spec upatch_reconcile_opts[] = {
	[UPATCH_RECONCILE_REPORT] = { "--report", 0, 0, "<path>",
		"write the JSON report; - for standard output" },
};

static const struct help_section upatch_reconcile_sections[] = {
	HELP_OPTIONS("options:", upatch_reconcile_opts),
};

static const struct help upatch_reconcile_help = {
	.usage   = "shirudo upatch reconcile [--report <path>]",
	.summary = "Run the attach script of each loaded upatch that has one "
		   "and make its map\nentries and its links on devices and into "
		   "files those of the plan: write the\nentries the plan names, "
		   "delete the others from a map the plan owns, attach the\n"
		   "links that are missing and remove the ones the plan no "
		   "longer names or whose\ndevice is gone. It also sets the "
		   "policy labels of the plan. One pass; systemd\nruns it when "
		   "a network device changes and from a timer (target).",
	.sections   = upatch_reconcile_sections,
	.n_sections = ARRAY_SIZE(upatch_reconcile_sections),
	.footer  =
"Examples:\n"
"  shirudo upatch reconcile\n"
"  shirudo upatch reconcile --report -",
};

struct xdp_work {
	char				name[UPATCH_NAME_MAX + 1];
	__u8				payload[UPATCH_PAYLOAD_HASH_LEN];
	struct upatch			u;
	struct prog_spec		*specs;
	struct attach_upatch_script	script;
};

static void xdp_work_free(struct xdp_work *work, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++) {
		attach_script_close(&work[i].script);
		prog_specs_free(work[i].specs, work[i].u.hdr.nr_progs);
		upatch_close(&work[i].u);
	}
	xfree(work, size_mul(count, sizeof(*work)));
}

/* Whether this boot's records hold the upatch with the payload pinned now. */
static int pin_is_measured(const char *name, __u8 *payload, bool *held)
{
	struct measured_set *set;
	int ret;

	*held = false;
	ret = measured_set_boot(&set);
	if (ret)
		return ret;
	*held = upatch_pin_measured(set, name, payload);
	measured_set_free(set);
	return 0;
}

static int reconcile_read(struct xdp_work *w)
{
	int ret;

	if (upatch_pin_payload(w->name, w->payload))
		return -ENODATA;
	ret = upatch_archive_specs(w->name, w->payload, &w->u, &w->specs);
	if (ret)
		return ret;
	ret = attach_script_open(&w->u, w->specs, w->u.hdr.nr_progs,
				 &w->script);
	if (ret) {
		prog_specs_free(w->specs, w->u.hdr.nr_progs);
		w->specs = NULL;
		upatch_close(&w->u);
	}
	return ret;
}

static int reconcile_fail_verify(const char *name, int err,
				 struct op_report *rep)
{
	if (err == -ESTALE || err == -ENODATA) {
		pr_err("upatch reconcile: the archive of %s is not what was loaded (tampered)",
		       name);
		rep_fail(rep, "pre_flight", "tampered", 0,
			 "archive differs from the loaded payload");
	} else {
		pr_err("upatch reconcile: cannot check %s: %s", name,
		       strerror(-err));
		rep_fail(rep, "pre_flight", "unknown", err, "archive check failed");
	}
	return 1;
}

static int reconcile_records_failed(int err, struct op_report *rep)
{
	pr_err("upatch reconcile: cannot read this boot's records: %s",
	       strerror(-err));
	rep_fail(rep, "pre_flight", "tpm_error", err,
		 "cannot read this boot's records");
	return 1;
}

/*
 * A load in progress has pins before it has an archive, and one that died
 * leaves pins without a record, which status reports as such. Only the
 * register lock tells those from a upatch the records hold whose archive
 * has changed, which is the one this refuses.
 */
static int reconcile_open(struct xdp_work *w, bool *skip,
			  struct op_report *rep)
{
	bool held;
	int lock, ret;

	*skip = false;
	if (!reconcile_read(w))
		return 0;
	lock = eventlog_lock();
	if (lock < 0) {
		rep_fail(rep, "pre_flight", "tpm_error", lock,
			 "cannot take the register lock");
		return 1;
	}
	ret = pin_is_measured(w->name, w->payload, &held);
	if (ret) {
		eventlog_unlock(lock);
		return reconcile_records_failed(ret, rep);
	}
	if (!held) {
		*skip = true;
		eventlog_unlock(lock);
		return 0;
	}
	ret = reconcile_read(w);
	eventlog_unlock(lock);
	return ret ? reconcile_fail_verify(w->name, ret, rep) : 0;
}

struct xdp_collect {
	struct xdp_work		*work;
	size_t			nr;
	struct op_report	*rep;
};

static int collect_one(const char *name, void *ctx)
{
	struct xdp_collect *c = ctx;
	struct xdp_work *grown, *w;
	struct upatch_pins pins;
	bool skip;
	int ret;

	ret = upatch_pins_read(name, &pins);
	if (ret && ret != -ENOENT) {
		rep_fail(c->rep, "pre_flight", "unknown", -ret,
			 "cannot read the pins of a upatch");
		return 1;
	}
	if (ret || (!pins.nr_dev_progs && !upatch_archive_scripted(name)))
		return 0;
	grown = xreallocarray(c->work, c->nr, c->nr + 1, sizeof(*c->work));
	if (!grown) {
		rep_fail(c->rep, "pre_flight", "unknown", ENOMEM, "out of memory");
		return 1;
	}
	c->work = grown;
	w = &c->work[c->nr];
	memset(w, 0, sizeof(*w));
	if (strscpy(w->name, name, sizeof(w->name)) < 0) {
		rep_fail(c->rep, "pre_flight", "unknown", ENAMETOOLONG,
			 "upatch name too long");
		return 1;
	}
	ret = reconcile_open(w, &skip, c->rep);
	if (!ret && !skip)
		c->nr++;
	return ret;
}

static int reconcile_collect(struct xdp_work **out, size_t *count,
			     struct op_report *rep)
{
	struct xdp_collect c = { .rep = rep };
	int ret;

	*out = NULL;
	*count = 0;
	ret = upatch_each_pinned(collect_one, &c);
	if (ret < 0) {
		rep_fail(rep, "pre_flight", "unknown", -ret,
			 "cannot read the pin directory");
		ret = 1;
	}
	if (ret) {
		xdp_work_free(c.work, c.nr);
		return ret;
	}
	*out = c.work;
	*count = c.nr;
	return 0;
}

/* What attaching the missing links of one upatch carries along. */
struct missing_links {
	__u32			next;	/* the first number no link pin has */
	struct link_refusals	refused;
	struct tcx_links	tcx;
};

/* A refusal that stands each pass until the device changes, which status reports. */
static bool device_refusal_stands(int err)
{
	return err == XDP_ERR_OCCUPIED || err == TCX_ERR_CHAIN_FULL;
}

/*
 * 0, or 1 after a report. A refusal is about this device alone, and the
 * next pass looks again, so one that stands is no warning here.
 */
static int reconcile_attach(const struct xdp_work *w, int prog_fd,
			    const struct attach_link *link,
			    struct missing_links *missing,
			    struct op_report *rep)
{
	const char *program = w->script.script.programs[link->program].name;
	const struct prog_spec *spec = &w->specs[link->program];
	struct device_attach a = {
		.upatch = w->name, .program = link->program, .spec = spec,
		.prog_fd = prog_fd, .ifindex = link->ifindex,
		.pin = missing->next, .tcx = &missing->tcx,
	};
	char dir[PATH_MAX], pin[PATH_MAX + 32];
	struct xdp_device dev;
	int ret;

	if (missing->next == UINT32_MAX ||
	    upatch_pin_path(dir, sizeof(dir), w->name, NULL) ||
	    upatch_link_pin(pin, sizeof(pin), dir, missing->next)) {
		rep_fail(rep, "link_create", "unknown", ENAMETOOLONG,
			 "no pin name left for the link");
		return 1;
	}
	ret = device_attach_one(&a, pin, &dev);
	if (!ret) {
		missing->next++;
		pr_audit("%s: %s attached to %s (ifindex %u)",
			 attach_kind_name(spec->kind), w->name,
			 xdp_device_name(&dev), link->ifindex);
		return 0;
	}
	if (ret == -EACCES || ret == -EPERM) {
		rep_fail(rep, "link_create", "lsm_denied", ret,
			 "the guards refused a device link");
		return 1;
	}
	if (ret == XDP_ERR_LINK_SCOPE || ret == TCX_ERR_LINK_SCOPE) {
		rep_fail(rep, "link_create", "attach_scope_mismatch",
			 device_attach_errno(ret), device_attach_strerror(ret));
		return 1;
	}
	if (device_attach_gone(ret, &a))
		return 0;
	if (device_attach_refused(ret)) {
		int err = link_refusals_add(&missing->refused, program, &dev,
					    link->ifindex, ret);

		if (err) {
			rep_fail(rep, "link_create", "unknown", err,
				 "cannot keep a refused link for the eventlog");
			return 1;
		}
	}
	if (!device_refusal_stands(ret) &&
	    !(link->skip_refused && device_attach_refused(ret)))
		pr_warn("%s: %s cannot attach to %s (ifindex %u): %s",
			attach_kind_name(spec->kind), w->name,
			xdp_device_name(&dev), link->ifindex,
			device_attach_strerror(ret));
	return 0;
}

static int reconcile_prog_failed(const char *name, int err,
				 struct op_report *rep)
{
	pr_err("upatch reconcile: a device program of %s: %s", name,
	       strerror(-err));
	rep_fail(rep, "pre_flight", cat_from_pin_errno(-err), err,
		 "cannot open a device program pin");
	return 1;
}

/* The plan has its links by program, so each program is opened once. */
static int reconcile_attach_missing(const struct xdp_work *w,
				    const struct attach_plan *plan,
				    struct attach_pins *pins,
				    struct missing_links *missing,
				    struct op_report *rep)
{
	__u32 program = UINT32_MAX, id, i;
	int prog_fd = -1, ret = 0;

	for (i = 0; i < plan->nr_links && !ret; i++) {
		const struct attach_link *link = &plan->links[i];

		if (attach_pins_hold(pins, link->program, link->ifindex))
			continue;
		if (link->program != program) {
			if (prog_fd >= 0)
				close(prog_fd);
			program = link->program;
			prog_fd = upatch_dev_prog_open(w->name,
						       w->specs[program].kind,
						       program, &id);
			if (prog_fd < 0)
				return reconcile_prog_failed(w->name, prog_fd,
							     rep);
		}
		ret = reconcile_attach(w, prog_fd, link, missing, rep);
	}
	if (prog_fd >= 0)
		close(prog_fd);
	return ret;
}

/*
 * Removes the pin of each link whose device is gone and of each link the
 * plan no longer names, which detaches the program from that device. A
 * link whose device is in another network namespace stays: no plan can
 * name that device, and root would otherwise take a program off a device
 * by moving it. So do two links of one program that read as on one
 * device, as one of them is on a device that is away.
 */
static int reconcile_remove(const struct xdp_work *w,
			    const struct attach_plan *plan,
			    const struct attach_pins *pins)
{
	int grant __cleanup(pin_grant_close) = -1;
	char dir[PATH_MAX], pin[PATH_MAX + 32];
	__u32 i;

	if (upatch_pin_path(dir, sizeof(dir), w->name, NULL))
		return -ENAMETOOLONG;
	for (i = 0; i < pins->nr_links; i++) {
		const struct attach_pinned *pinned = &pins->links[i];

		if (pinned->away)
			continue;
		if (pinned->ifindex &&
		    attach_plan_find(plan, pinned->program, pinned->ifindex))
			continue;
		if (attach_pin_ambiguous(pins, i)) {
			pr_warn("%s: %s keeps link_%u, which its plan no longer names: a second link reads as on ifindex %u, and one of the two is on a device that left this network namespace",
				attach_kind_name(w->specs[pinned->program].kind),
				w->name, pinned->pin, pinned->ifindex);
			continue;
		}
		if (grant < 0)
			grant = pin_grant_open(w->name);
		if (grant < 0)
			return grant;
		if (upatch_link_pin(pin, sizeof(pin), dir, pinned->pin))
			return -ENAMETOOLONG;
		if (unlink(pin))
			return -errno;
		if (pinned->ifindex)
			pr_audit("%s: %s detached from ifindex %u, which its plan no longer names",
				 attach_kind_name(w->specs[pinned->program].kind),
				 w->name, pinned->ifindex);
		else
			pr_info("%s: removed %s, its device is gone",
				attach_kind_name(w->specs[pinned->program].kind),
				pin);
	}
	return 0;
}

/*
 * Removes the pin of each link into a file that the plan no longer names,
 * which takes the probe out of that file.
 */
static int reconcile_remove_probes(const struct xdp_work *w,
				   const struct upatch_probes *probes)
{
	int grant __cleanup(pin_grant_close) = -1;
	char pin[PATH_MAX];
	__u32 i;

	for (i = 0; i < probes->pins.nr; i++) {
		const struct probe_pinned *pinned = &probes->pins.links[i];

		if (probes->planned[i])
			continue;
		if (grant < 0)
			grant = pin_grant_open(w->name);
		if (grant < 0)
			return grant;
		if (upatch_probe_link_pin(pin, sizeof(pin), w->name, &pinned->named))
			return -ENAMETOOLONG;
		if (unlink(pin))
			return -errno;
		pr_audit("uprobe: %s detached at offset 0x%x from the file with device 0x%llx and inode 0x%llx, which its plan no longer names",
			 w->name, pinned->offset, pinned->named.dev, pinned->named.ino);
	}
	return 0;
}

/*
 * 0, or 1 after a report. A refusal is about this file alone and stands
 * until the file changes, so it is no warning here: the eventlog has it
 * once, and status while it lasts.
 */
static int reconcile_attach_probe(const struct xdp_work *w, int prog_fd,
				  const struct attach_probe *probe,
				  const struct probe_status *st,
				  struct missing_links *missing,
				  struct op_report *rep)
{
	const char *function = w->script.script.programs[probe->program].name;
	__u32 kind = w->specs[probe->program].kind;
	int ret;

	ret = probe_attach_one(w->name, prog_fd, kind, probe, st);
	if (!ret) {
		pr_audit("%s: %s attached %s at offset 0x%x of %s",
			 attach_kind_name(kind), w->name, function, probe->offset,
			 probe->file);
		return 0;
	}
	if (probe_attach_refused(ret)) {
		int err = link_refusals_add_probe(&missing->refused, function,
						  probe, ret);

		if (!err)
			return 0;
		rep_fail(rep, "link_create", "unknown", err,
			 "cannot keep a refused link for the eventlog");
		return 1;
	}
	pr_err("%s: %s cannot attach %s at offset 0x%x of %s: %s",
	       attach_kind_name(kind), w->name, function, probe->offset,
	       probe->file, probe_attach_strerror(ret));
	rep_fail(rep, "link_create", cat_from_attach_err(ret),
		 probe_attach_errno(ret), "cannot put a link into a file");
	return 1;
}

/*
 * The plan has its links by program, so each program is opened once. A
 * link whose path names no file of its build is left for status to report.
 */
static int reconcile_attach_probes(const struct xdp_work *w,
				   const struct attach_plan *plan,
				   const struct upatch_probes *probes,
				   struct missing_links *missing,
				   struct op_report *rep)
{
	__u32 program = UINT32_MAX, id, i;
	int prog_fd = -1, ret = 0;

	for (i = 0; i < plan->nr_probes && !ret; i++) {
		const struct attach_probe *probe = &plan->probes[i];
		const struct probe_status *st = &probes->status[i];

		if (!st->to_attach)
			continue;
		if (probe->program != program) {
			if (prog_fd >= 0)
				close(prog_fd);
			program = probe->program;
			prog_fd = upatch_dev_prog_open(w->name,
						       w->specs[program].kind,
						       program, &id);
			if (prog_fd < 0)
				return reconcile_prog_failed(w->name, prog_fd,
							     rep);
		}
		ret = reconcile_attach_probe(w, prog_fd, probe, st, missing, rep);
	}
	if (prog_fd >= 0)
		close(prog_fd);
	return ret;
}

static int reconcile_probes(const struct xdp_work *w,
			    const struct attach_plan *plan,
			    struct missing_links *missing,
			    struct op_report *rep)
{
	struct upatch_probes probes;
	int ret;

	ret = upatch_probes_read(w->name, w->specs, w->u.hdr.nr_progs, plan,
				 &probes);
	if (ret) {
		pr_err("upatch reconcile: cannot read the uprobe links of %s: %s", w->name,
		       strerror(-ret));
		rep_fail(rep, "pre_flight", cat_from_pin_errno(-ret), ret,
			 "cannot read the uprobe links");
		ret = 1;
		goto out;
	}
	ret = reconcile_remove_probes(w, &probes);
	if (ret) {
		rep_fail(rep, "link_create", ret == -EACCES || ret == -EPERM ?
			 "lsm_denied" : "unknown", ret,
			 "cannot remove a uprobe link");
		ret = 1;
		goto out;
	}
	ret = reconcile_attach_probes(w, plan, &probes, missing, rep);
out:
	upatch_probes_free(&probes);
	return ret;
}

static int reconcile_pins_failed(const char *name, int err,
				 struct op_report *rep)
{
	pr_err("upatch reconcile: the device links of %s: %s", name,
	       strerror(-err));
	rep_fail(rep, "pre_flight", cat_from_pin_errno(-err), err,
		 "cannot read the device links");
	return 1;
}

/*
 * 0, or 1 after a report for the pass to stop at. A refusal the eventlog
 * has no room for fails the pass and stops none of it: the limit is the
 * operator's to raise, and the other upatches still get their links.
 * reported keeps the failure the report already has.
 */
static int reconcile_note_refused(const struct xdp_work *w,
				  const struct link_refusals *refused,
				  const struct measured_set *noted,
				  struct op_report *rep, bool reported)
{
	const char *category;
	int ret;

	ret = note_link_refusals("reconcile", w->name, w->payload, refused,
				 noted, rep->chain_after, &category);
	if (!ret)
		return 0;
	if (!reported)
		rep_fail(rep, "tpm_extend", category, ret,
			 "cannot record a refused link");
	return ret != -ENOSPC;
}

static bool plan_maps_applied(const char *upatch,
			      const struct attach_plan *plan)
{
	struct plan_map *maps = NULL;
	struct map_plan_gap gap;
	bool applied = true;
	__u32 i;

	if (!plan->nr_maps)
		return true;
	if (plan_maps_open(upatch, plan, &maps))
		return false;
	for (i = 0; i < plan->nr_maps && applied; i++)
		applied = !map_plan_compare(&maps[i], &plan->maps[i], &gap) &&
			  !gap.missing && !gap.stale;
	plan_maps_close(maps, plan->nr_maps);
	return applied;
}

static bool plan_probes_applied(const struct xdp_work *w,
				const struct attach_plan *plan)
{
	struct upatch_probes probes;
	bool applied;

	applied = !upatch_probes_read(w->name, w->specs, w->u.hdr.nr_progs, plan,
				      &probes) &&
		  upatch_probes_applied(&probes);
	upatch_probes_free(&probes);
	return applied;
}

static bool plan_labels_applied(const struct attach_plan *plan)
{
	__u32 lacking;

	return !upatch_labels_lacking(plan, &lacking) && !lacking;
}

/*
 * A plan the maps do not take is a failed script: the upatch keeps what
 * it has, and the pass goes on to the others. 1 with a report for an
 * error of the kernel, which stops the pass as a link it refuses does.
 */
static int reconcile_maps(const struct xdp_work *w,
			  const struct attach_plan *plan, bool *script_failed,
			  struct op_report *rep)
{
	struct plan_map *maps = NULL;
	int ret;

	if (!plan->nr_maps)
		return 0;
	ret = plan_maps_open(w->name, plan, &maps);
	if (ret == -ENOENT)
		pr_err("attach plan: %s has not pinned every map that its plan names",
		       w->name);
	if (!ret) {
		ret = plan_maps_write(w->name, plan, maps);
		plan_maps_close(maps, plan->nr_maps);
	}
	if (!ret)
		return 0;
	if (ret == -ENOENT || ret == -EINVAL) {
		pr_err("upatch reconcile: the maps of %s did not take the entries of its plan, so its map entries and links stay as they are",
		       w->name);
		*script_failed = true;
		return 0;
	}
	rep_fail(rep, "attach_plan", cat_from_attach_err(ret), ret,
		 "cannot make the entries of a map those of its plan");
	return 1;
}

/*
 * Takes the links of a pass off again by their pins alone, link_<first>
 * to the one before link_<next>, for a pass that could not read where
 * they are: a link nothing confirmed must not stay for the next pass,
 * which takes it for one an earlier plan made.
 */
static int pass_links_remove(const char *name, __u32 first, __u32 next)
{
	int grant __cleanup(pin_grant_close) = -1;
	char dir[PATH_MAX], pin[PATH_MAX + 32];
	int ret = 0;
	__u32 n;

	if (first == next)
		return 0;
	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	grant = pin_grant_open(name);
	if (grant < 0)
		return grant;
	for (n = first; n < next; n++) {
		if (upatch_link_pin(pin, sizeof(pin), dir, n))
			return -ENAMETOOLONG;
		if (unlink(pin) && errno != ENOENT && !ret)
			ret = -errno;
	}
	return ret;
}

/*
 * 0, or 1 after a report. A second run that fails takes the device links
 * of this pass, from link_<first> to the one before link_<next>, off
 * again; what the first plan wrote and removed before stays, and the
 * next pass looks again. The map entries of the second plan go over
 * those of the first: a key that names a device by its index is as old
 * as the index of a link.
 */
static int reconcile_confirm(const struct xdp_work *w, __u32 first, __u32 next,
			     bool *script_failed, struct op_report *rep)
{
	struct attach_plan second;
	int script_err, undone, ret;

	ret = device_links_confirm(w->name, &w->script.script, &w->u,
				   ATTACH_REASON_EVENT, w->specs, first,
				   &second, &script_err);
	if (ret) {
		pr_err("upatch reconcile: cannot confirm the device links this pass gave %s: %s",
		       w->name, strerror(-ret));
		undone = pass_links_remove(w->name, first, next);
		if (undone)
			pr_err("upatch reconcile: cannot remove the device links this pass gave %s: %s",
			       w->name, strerror(-undone));
		rep_fail(rep, "link_create", ret == -EACCES || ret == -EPERM ?
			 "lsm_denied" : "unknown", ret,
			 "cannot confirm the device links by a second run of the attach script");
		ret = 1;
	} else if (script_err == -EINVAL) {
		pr_err("upatch reconcile: the attach script of %s failed in its second run, so the device links of this pass are removed",
		       w->name);
		*script_failed = true;
	} else if (script_err) {
		rep_fail(rep, "attach_plan", "unknown", script_err,
			 "cannot run an attach script");
		ret = 1;
	} else {
		ret = reconcile_maps(w, &second, script_failed, rep);
	}
	if (!script_err)
		attach_plan_free(&second);
	return ret;
}

static int reconcile_apply(const struct xdp_work *w,
			   const struct attach_plan *plan, bool *script_failed,
			   struct op_report *rep)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	struct measured_set *noted = NULL;
	struct missing_links missing = {};
	struct attach_pins pins = {};
	bool refused = false;
	struct upatch again;
	int lock, ret;
	__u32 first;

	lock = eventlog_lock();
	if (lock < 0) {
		rep_fail(rep, "pre_flight", "tpm_error", lock,
			 "cannot take the register lock");
		return 1;
	}
	ret = measured_set_boot(&noted);
	if (ret) {
		ret = reconcile_records_failed(ret, rep);
		goto out;
	}
	if (!upatch_pin_measured(noted, w->name, payload) ||
	    memneq_explicit(payload, w->payload, sizeof(payload)))
		goto out;
	ret = upatch_archive_verify(w->name, payload, &again);
	if (ret) {
		ret = reconcile_fail_verify(w->name, ret, rep);
		goto out;
	}
	upatch_close(&again);
	ret = reconcile_maps(w, plan, &refused, rep);
	if (ret || refused) {
		*script_failed |= refused;
		goto out;
	}
	plan_labels_set(w->name, plan, -1, false);
	ret = upatch_device_pins(w->name, w->specs, w->u.hdr.nr_progs, &pins,
				 &missing.next);
	if (ret) {
		ret = reconcile_pins_failed(w->name, ret, rep);
		goto out;
	}
	ret = reconcile_remove(w, plan, &pins);
	if (ret) {
		rep_fail(rep, "link_create", ret == -EACCES || ret == -EPERM ?
			 "lsm_denied" : "unknown", ret,
			 "cannot remove a device link");
		ret = 1;
		goto out;
	}
	first = missing.next;
	ret = reconcile_attach_missing(w, plan, &pins, &missing, rep);
	/* The links that went on before a failure are looked at as well, and the map entries. */
	if ((missing.next != first || plan->nr_maps) &&
	    reconcile_confirm(w, first, missing.next, script_failed, ret ? NULL : rep))
		ret = 1;
	if (!ret)
		ret = reconcile_probes(w, plan, &missing, rep);
	/* So are the refusals it met before one, which the next pass may not meet. */
	if (reconcile_note_refused(w, &missing.refused, noted, rep, ret))
		ret = 1;
out:
	tcx_links_free(&missing.tcx);
	link_refusals_free(&missing.refused);
	measured_set_free(noted);
	attach_pins_free(&pins);
	eventlog_unlock(lock);
	return ret;
}

static int reconcile_preflight(struct op_report *rep)
{
	key_serial_t keyring, serial;

	if (netns_initial()) {
		rep_fail(rep, "pre_flight", "not_initialized", 0,
			 "not in the initial network namespace");
		return 1;
	}
	if (!path_exists(LSM_LINK_PIN) || path_exists(eventlog_pending_path())) {
		rep_fail(rep, "pre_flight", "not_initialized", 0,
			 "init has not finished on the root file system");
		return 1;
	}
	return trust_anchor_keyring(&keyring, &serial, rep) ? 1 : 0;
}

static int reconcile_links(const struct xdp_work *w,
			   const struct attach_plan *plan, bool *script_failed,
			   struct op_report *rep)
{
	struct attach_pins pins;
	bool applied;
	__u32 next;

	/*
	 * Without the register lock a missing pin may be an unload or an
	 * upgrade, so a failure here only sends the upatch on to
	 * reconcile_apply(), which can tell.
	 */
	applied = !upatch_device_pins(w->name, w->specs, w->u.hdr.nr_progs,
				      &pins, &next) &&
		  attach_plan_applied(plan, &pins) &&
		  plan_probes_applied(w, plan) &&
		  plan_maps_applied(w->name, plan) &&
		  plan_labels_applied(plan);
	attach_pins_free(&pins);
	return applied ? 0 : reconcile_apply(w, plan, script_failed, rep);
}

/*
 * A script that fails gives no plan, which is not a plan without links:
 * its upatch keeps the links it has, and the pass goes on to the others.
 */
static int reconcile_upatch(const struct xdp_work *w, bool *script_failed,
			    struct op_report *rep)
{
	struct attach_plan plan;
	int ret;

	ret = attach_script_plan(-1, &w->script.script, &w->u, ATTACH_REASON_EVENT,
				 &plan);
	if (ret == -EINVAL) {
		pr_err("upatch reconcile: the attach script of %s failed, so its map entries and links stay as they are",
		       w->name);
		*script_failed = true;
		return 0;
	}
	if (ret) {
		rep_fail(rep, "attach_plan", "unknown", ret,
			 "cannot run an attach script");
		return 1;
	}
	ret = reconcile_links(w, &plan, script_failed, rep);
	attach_plan_free(&plan);
	return ret;
}

/*
 * A link the pass attached or removed can have changed the place of
 * others, and a load, an unload or a purge can have failed to move one.
 * Without the register lock a chain can be seen while a command changes
 * it, so what looks out of order is looked at again under the lock.
 */
static void reconcile_tcx_order(void)
{
	int lock;

	if (!tcx_chains_misordered())
		return;
	lock = eventlog_lock();
	if (lock < 0) {
		pr_warn("upatch reconcile: cannot take the register lock to put the tcx chains in order: %s",
			strerror(-lock));
		return;
	}
	upatch_tcx_arrange();
	eventlog_unlock(lock);
}

/*
 * Every upatch is checked before any is attached: a changed archive stops
 * the pass, so nothing keeps acting on a host in that state.
 */
static int cmd_upatch_reconcile(int argc, const char **argv)
{
	struct op_report rep = { .op = "upatch_reconcile", .phase = "done" };
	struct xdp_work *work = NULL;
	bool script_failed = false;
	const char *report = NULL;
	size_t nr_work = 0, n;
	struct opt_parser p;
	int ret = 1, opt;

	OPT_INIT(&p, "upatch reconcile", upatch_reconcile_opts,
		 &upatch_reconcile_help, argc, argv, 1);
	for (opt = opt_next(&p); opt != OPT_END; opt = opt_next(&p)) {
		switch (opt) {
		case UPATCH_RECONCILE_REPORT:
			report = p.value;
			break;
		case OPT_ARG:
			opt_usage(&p, "unexpected argument '%s'", p.value);
			return EXIT_USAGE;
		case OPT_DONE:
			return 0;
		default:
			return EXIT_USAGE;
		}
	}
	if (reconcile_preflight(&rep) ||
	    reconcile_collect(&work, &nr_work, &rep))
		goto done;
	for (n = 0; n < nr_work; n++)
		if (reconcile_upatch(&work[n], &script_failed, &rep))
			goto done;
	reconcile_tcx_order();
	if (script_failed) {
		rep_fail(&rep, "attach_plan", "attach_script_failed", 0,
			 "an attach script failed");
		goto done;
	}
	/* A refusal without room in the eventlog failed the pass and let it go on. */
	if (rep.category)
		goto done;
	rep.ok = true;
	rep.tpm_present = rep.chain_after[0] != '\0';
	ret = 0;
done:
	/* Not every refusal above has a line of its own; this one has all. */
	if (!rep.ok)
		pr_err("upatch reconcile: failed (phase: %s, category: %s): %s",
		       rep.phase ? rep.phase : "?",
		       rep.category ? rep.category : "unknown",
		       rep.message[0] ? rep.message :
		       rep.err ? strerror(rep.err) : "?");
	xdp_work_free(work, nr_work);
	if (report)
		report_emit(report, &rep);
	report_free(&rep);
	return ret;
}

static const struct help_item upatch_subcmds[] = {
	{ "load",   "load a signed .upatch and measure it (target)" },
	{ "unload", "apply a signed unload directive and measure it (target)" },
	{ "list",   "list the archived and the loaded upatches (target)" },
	{ "info",   "describe a .upatch file, on any host" },
	{ "get",    "describe a loaded upatch (target)" },
	{ "map",    "show or export the maps of loaded upatches (target)" },
	{ "plan",   "print the plan the attach script of a loaded upatch returns (target)" },
	{ "reconcile", "apply the plans of the attach scripts to maps and devices (target)" },
	{ "replay", "print the plan an attach script returns over a recording (operator)" },
};

static const struct help_section upatch_help_sections[] = {
	HELP_ITEMS("subcommands:", upatch_subcmds),
};

static const struct help upatch_help = {
	.usage      = "shirudo upatch <subcommand> [<args>...]",
	.summary    = "Load, unload and inspect signed BPF upatches. info reads "
		      "a .upatch file\non any host and replay runs its attach "
		      "script on the operator host; the\nother subcommands act "
		      "on this target's kernel and state.",
	.sections   = upatch_help_sections,
	.n_sections = ARRAY_SIZE(upatch_help_sections),
};

int cmd_upatch(int argc, const char **argv)
{
	const char *canonical;

	if (argc < 2 || is_help(argv[1])) {
		print_help(&upatch_help);
		return argc < 2 ? EXIT_USAGE : 0;
	}
	if (is_list_cmds(argv[1])) {
		print_subcmd_list(upatch_subcmds,
				  ARRAY_SIZE(upatch_subcmds));
		return 0;
	}
	if (is_list_opts(argv[1]))
		return 0;
	canonical = resolve_subcommand("upatch", argv[1],
				       upatch_subcmds,
				       ARRAY_SIZE(upatch_subcmds));
	if (!canonical)
		return EXIT_USAGE;
	if (strcmp(canonical, "info") == 0)
		return cmd_upatch_info(argc - 1, argv + 1);
	if (strcmp(canonical, "load") == 0)
		return cmd_upatch_load(argc - 1, argv + 1);
	if (strcmp(canonical, "unload") == 0)
		return cmd_upatch_unload(argc - 1, argv + 1);
	if (strcmp(canonical, "list") == 0)
		return cmd_upatch_list(argc - 1, argv + 1);
	if (strcmp(canonical, "get") == 0)
		return cmd_upatch_get(argc - 1, argv + 1);
	if (strcmp(canonical, "map") == 0)
		return cmd_upatch_map(argc - 1, argv + 1);
	if (strcmp(canonical, "plan") == 0)
		return cmd_upatch_plan(argc - 1, argv + 1);
	if (strcmp(canonical, "reconcile") == 0)
		return cmd_upatch_reconcile(argc - 1, argv + 1);
	if (strcmp(canonical, "replay") == 0)
		return build_forward("upatch replay",
				     (const char *const[]){ "upatch", "replay", NULL },
				     argc - 2, argv + 2);
	return EXIT_USAGE;	/* unreachable */
}

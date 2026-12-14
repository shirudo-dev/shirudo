// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

/*
 * Runs an attach script as shirudo does for a upatch and prints the plan
 * it returns, one link a line: the program, the ifindex and what a
 * refusal of the kernel does, then one link into a file a line: the
 * program, the file, the build ID, the offset, the cookie, the bytes
 * expected at the offset or -, and what a refusal does, and then one map
 * entry a line: the map,
 * the key and the value in hex, one owned map a line and one label a
 * line: the path and the bit. With export it runs the export function
 * over the links given and prints the OTLP value of the table it returns.
 *
 *   test-attach-script [--upatch=<file.upatch>] \
 *                      [--record=<file>|--replay=<file>] <load|boot|event> \
 *                      <entrypoint> <placed-programs> <other-programs> \
 *                      <source>...
 *   test-attach-script [--upatch=<file.upatch>] export[=<links>] \
 *                      <function> <placed-programs> <other-programs> \
 *                      <source>...
 *
 * Each list of programs is <name>=<section>[,...] or - for none; a plan
 * places only a program of the first, into files when its section is a
 * bare uprobe or uretprobe and on devices otherwise. The links are
 * <program>:<ifindex>:<state>[:<reason>][,...], with
 * <file>@<build id>@<offset>@<cookie> in place of the ifindex for a link
 * into a file. The sources load in the
 * order given. The script reads the devices of the network namespace the
 * helper runs in, and as input.rodata the variables of the upatch that
 * --upatch names. With --record the dumps and the build IDs of the run go
 * to the file as a recording, and with --replay the run reads them from
 * one and opens no socket and no file.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "util/attach.h"
#include "util/attach_recording.h"
#include "util/hex.h"
#include "util/io.h"
#include "util/malloc.h"
#include "util/upatch.h"

#define PROGRAMS_MAX	16
#define SOURCES_MAX	4
#define SOURCE_MAX	(1u << 20)
#define LINKS_MAX	16
/* The default of map_export.log_record_max_bytes. */
#define BODY_MAX	(1u << 20)

/* Of the programs a plan places, a bare uprobe or uretprobe goes into files. */
static enum attach_site placed_site(const char *section)
{
	static const char *const bare[] = { "uprobe", "uprobe.s", "uretprobe", "uretprobe.s" };
	size_t i;

	for (i = 0; i < ARRAY_SIZE(bare); i++) {
		if (!strcmp(section, bare[i]))
			return ATTACH_SITE_FILE;
	}
	return ATTACH_SITE_DEVICE;
}

static int add_programs(char *list, bool placed, struct attach_program *programs,
			__u32 *nr)
{
	char *name, *next;

	if (!strcmp(list, "-"))
		return 0;
	for (name = list; name; name = next) {
		char *section = strchr(name, '=');

		next = strchr(name, ',');
		if (next)
			*next++ = '\0';
		if (!section || *nr == PROGRAMS_MAX)
			return -EINVAL;
		*section++ = '\0';
		programs[(*nr)++] = (struct attach_program){
			.name = name, .section = section,
			.site = placed ? placed_site(section) : ATTACH_SITE_NONE,
		};
	}
	return 0;
}

static int reason_of(const char *word, enum attach_reason *reason)
{
	static const char *const words[] = {
		[ATTACH_REASON_LOAD] = "load",
		[ATTACH_REASON_BOOT] = "boot",
		[ATTACH_REASON_EVENT] = "event",
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(words); i++) {
		if (!strcmp(word, words[i])) {
			*reason = (enum attach_reason)i;
			return 0;
		}
	}
	return -EINVAL;
}

/* The next field of a link, cut at its colon; NULL after the last. */
static char *link_field(char **at)
{
	char *field = *at, *colon;

	if (!field)
		return NULL;
	colon = strchr(field, ':');
	if (colon)
		*colon++ = '\0';
	*at = colon;
	return field;
}

/* <file>@<build id>@<offset>@<cookie>, cut at each @. */
static int file_place(char *place, struct attach_export_link *link)
{
	char *build_id = strchr(place, '@'), *offset, *cookie;
	__u64 value;

	offset = build_id ? strchr(build_id + 1, '@') : NULL;
	cookie = offset ? strchr(offset + 1, '@') : NULL;
	if (!cookie)
		return -EINVAL;
	*build_id++ = '\0';
	*offset++ = '\0';
	*cookie++ = '\0';
	link->in_file = true;
	link->file = place;
	link->build_id = build_id;
	if (parse_u64(offset, strlen(offset), UINT_MAX, &value))
		return -EINVAL;
	link->offset = (__u32)value;
	return parse_u64(cookie, strlen(cookie), UINT64_MAX, &link->cookie);
}

/* The links behind the = of the first argument, which may have none. */
static int add_links(char *arg, struct attach_export_link *links, __u32 *nr)
{
	char *list = strchr(arg, '='), *next;

	for (list = list ? list + 1 : NULL; list && *list; list = next) {
		struct attach_export_link *link = &links[*nr];
		__u64 value = 0;
		char *place;

		next = strchr(list, ',');
		if (next)
			*next++ = '\0';
		if (*nr == LINKS_MAX)
			return -EINVAL;
		link->program = link_field(&list);
		place = link_field(&list);
		link->state = link_field(&list);
		link->reason = link_field(&list);
		if (!place || !link->state)
			return -EINVAL;
		if (place[0] == '/' ? file_place(place, link) :
		    parse_u64(place, strlen(place), UINT_MAX, &value))
			return -EINVAL;
		link->ifindex = (__u32)value;
		(*nr)++;
	}
	return 0;
}

static int print_export(const struct attach_script *script,
			const struct upatch *u,
			const struct attach_export_link *links, __u32 nr_links)
{
	size_t len = 0;
	char *body = NULL;
	int ret;

	ret = attach_script_export(script, u, links, nr_links, BODY_MAX, &body,
				   &len);
	if (ret)
		return ret;
	printf("%s\n", body);
	xfree(body, len + 1);
	return 0;
}

static int print_bytes(const __u8 *bytes, __u32 len)
{
	size_t size = 2 * (size_t)len + 1;
	char *hex = xmalloc(size);

	if (!hex)
		return -ENOMEM;
	hex_encode(bytes, len, hex);
	printf(" %s", len ? hex : "-");
	xfree(hex, size);
	return 0;
}

static int print_plan(const struct attach_script *script,
		      const struct attach_plan *plan)
{
	int ret = 0;
	__u32 i;

	for (i = 0; i < plan->nr_links; i++)
		printf("link %s %u %s\n",
		       script->programs[plan->links[i].program].name,
		       plan->links[i].ifindex,
		       plan->links[i].skip_refused ? "skip" : "fail");
	for (i = 0; i < plan->nr_probes && !ret; i++) {
		const struct attach_probe *probe = &plan->probes[i];

		printf("probe %s %s", script->programs[probe->program].name, probe->file);
		ret = print_bytes(probe->build_id, probe->build_id_len);
		printf(" 0x%x 0x%llx", probe->offset, probe->cookie);
		if (!ret)
			ret = print_bytes(probe->expect, probe->expect_len);
		printf(" %s\n", probe->skip_refused ? "skip" : "fail");
	}
	for (i = 0; i < plan->nr_entries && !ret; i++) {
		const struct attach_map_entry *entry = &plan->entries[i];

		printf("map %s", plan->maps[entry->map].name);
		ret = print_bytes(entry->key, entry->key_len);
		if (!ret)
			ret = print_bytes(entry->value, entry->value_len);
		printf("\n");
	}
	for (i = 0; i < plan->nr_maps; i++) {
		if (plan->maps[i].owned)
			printf("owned %s\n", plan->maps[i].name);
	}
	for (i = 0; i < plan->nr_labels; i++)
		printf("label %s 0x%llx\n", plan->labels[i].path,
		       plan->labels[i].bit);
	return ret;
}

static int read_sources(char **paths, int nr, struct attach_source *sources,
			char **texts)
{
	int i, ret;

	for (i = 0; i < nr; i++) {
		const char *name = strrchr(paths[i], '/');

		ret = read_file(paths[i], SOURCE_MAX, &texts[i], &sources[i].len);
		if (ret) {
			fprintf(stderr, "test-attach-script: %s: %s\n", paths[i],
				strerror(-ret));
			return ret;
		}
		sources[i].name = name ? name + 1 : paths[i];
		sources[i].text = texts[i];
	}
	return 0;
}

static int plan_recorded(const struct attach_script *script,
			 const struct upatch *u, enum attach_reason reason,
			 const char *path, struct attach_plan *plan)
{
	struct attach_recorder recorder = {};
	const __u8 *bytes;
	int fd, ret, err;
	size_t len;

	ret = attach_script_record(script, u, reason, &recorder, plan);
	err = attach_recorder_bytes(&recorder, &bytes, &len);
	fd = err ? -1 : open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0 || write_complete(fd, bytes, len) || close(fd)) {
		fprintf(stderr, "test-attach-script: cannot write %s\n", path);
		ret = ret ? ret : -EIO;
	}
	attach_recorder_free(&recorder);
	return ret;
}

static int plan_replayed(const struct attach_script *script,
			 const struct upatch *u, enum attach_reason reason,
			 const char *path, struct attach_plan *plan)
{
	struct attach_recording recording;
	__u8 *bytes = NULL;
	size_t len = 0;
	int ret;

	ret = read_file(path, ATTACH_RECORDING_BYTES_MAX, &bytes, &len);
	if (!ret)
		ret = attach_recording_parse(bytes, len, &recording);
	if (ret)
		fprintf(stderr, "test-attach-script: %s: %s\n", path,
			strerror(-ret));
	else
		ret = attach_script_replay(script, u, reason, &recording, plan);
	xfree(bytes, bytes ? len + 1 : 0);
	return ret;
}

int main(int argc, char **argv)
{
	struct attach_program programs[PROGRAMS_MAX];
	struct attach_source sources[SOURCES_MAX] = {};
	struct attach_script script = {
		.sources = sources,
		.programs = programs,
		.policy = true,
	};
	struct attach_export_link links[LINKS_MAX] = {};
	char *texts[SOURCES_MAX] = {};
	struct attach_plan plan = {};
	const char *record = NULL, *replay = NULL;
	const struct upatch *upatch = NULL;
	enum attach_reason reason;
	struct upatch u = {};
	__u32 nr_links = 0;
	bool export;
	int i, ret;

	if (argc > 1 && str_has_prefix(argv[1], "--upatch=")) {
		ret = upatch_open(argv[1] + strlen("--upatch="), &u);
		if (ret) {
			fprintf(stderr, "test-attach-script: %s: %s\n", argv[1],
				strerror(-ret));
			return 1;
		}
		upatch = &u;
		argv++;
		argc--;
	}
	if (argc > 1 && str_has_prefix(argv[1], "--record=")) {
		record = argv[1] + strlen("--record=");
		argv++;
		argc--;
	} else if (argc > 1 && str_has_prefix(argv[1], "--replay=")) {
		replay = argv[1] + strlen("--replay=");
		argv++;
		argc--;
	}
	export = argc > 1 && (!strcmp(argv[1], "export") ||
			      str_has_prefix(argv[1], "export="));
	if (argc < 6 || argc > 5 + SOURCES_MAX || (export && (record || replay)) ||
	    (export ? add_links(argv[1], links, &nr_links) :
		      reason_of(argv[1], &reason)) ||
	    add_programs(argv[3], true, programs, &script.nr_programs) ||
	    add_programs(argv[4], false, programs, &script.nr_programs)) {
		fprintf(stderr, "usage: test-attach-script [--upatch=<file.upatch>] [--record=<file>|--replay=<file>] <load|boot|event>|export[=<links>] <function> <placed-programs> <other-programs> <source>...\n");
		return 2;
	}
	if (export)
		script.export = argv[2];
	else
		script.entrypoint = argv[2];
	script.nr_sources = (__u32)(argc - 5);
	ret = read_sources(argv + 5, argc - 5, sources, texts);
	if (!ret && export)
		ret = print_export(&script, upatch, links, nr_links);
	else if (!ret && record)
		ret = plan_recorded(&script, upatch, reason, record, &plan);
	else if (!ret && replay)
		ret = plan_replayed(&script, upatch, reason, replay, &plan);
	else if (!ret)
		ret = attach_script_plan(-1, &script, upatch, reason, &plan);
	if (!ret && !export)
		ret = print_plan(&script, &plan);
	attach_plan_free(&plan);
	for (i = 0; i < SOURCES_MAX; i++)
		xfree(texts[i], texts[i] ? sources[i].len + 1 : 0);
	if (upatch)
		upatch_close(&u);
	return ret ? 1 : 0;
}

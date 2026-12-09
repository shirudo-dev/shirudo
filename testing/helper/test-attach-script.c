// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

/*
 * Runs an attach script as shirudo does for a upatch and prints the plan
 * it returns, one link a line: the program, the ifindex and what a
 * refusal of the kernel does.
 *
 *   test-attach-script <load|boot|event> <entrypoint> <device-programs> \
 *                      <other-programs> <source>...
 *
 * Each list of programs is <name>=<section>[,...] or - for none; only a
 * program of the first may go on a device. The sources load in the order
 * given. The script reads the devices of the network namespace the helper
 * runs in.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "util/attach.h"
#include "util/io.h"
#include "util/malloc.h"

#define PROGRAMS_MAX	16
#define SOURCES_MAX	4
#define SOURCE_MAX	(1u << 20)

static int add_programs(char *list, bool device, struct attach_program *programs,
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
			.name = name, .section = section, .device = device,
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

static void print_plan(const struct attach_script *script,
		       const struct attach_plan *plan)
{
	__u32 i;

	for (i = 0; i < plan->nr_links; i++)
		printf("link %s %u %s\n",
		       script->programs[plan->links[i].program].name,
		       plan->links[i].ifindex,
		       plan->links[i].skip_refused ? "skip" : "fail");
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

int main(int argc, char **argv)
{
	struct attach_program programs[PROGRAMS_MAX];
	struct attach_source sources[SOURCES_MAX] = {};
	struct attach_script script = {
		.sources = sources,
		.programs = programs,
	};
	char *texts[SOURCES_MAX] = {};
	struct attach_plan plan = {};
	enum attach_reason reason;
	int i, ret;

	if (argc < 6 || argc > 5 + SOURCES_MAX || reason_of(argv[1], &reason) ||
	    add_programs(argv[3], true, programs, &script.nr_programs) ||
	    add_programs(argv[4], false, programs, &script.nr_programs)) {
		fprintf(stderr, "usage: test-attach-script <load|boot|event> <entrypoint> <device-programs> <other-programs> <source>...\n");
		return 2;
	}
	script.entrypoint = argv[2];
	script.nr_sources = (__u32)(argc - 5);
	ret = read_sources(argv + 5, argc - 5, sources, texts);
	if (!ret)
		ret = attach_script_plan(&script, reason, &plan);
	if (!ret)
		print_plan(&script, &plan);
	attach_plan_free(&plan);
	for (i = 0; i < SOURCES_MAX; i++)
		xfree(texts[i], texts[i] ? sources[i].len + 1 : 0);
	return ret ? 1 : 0;
}

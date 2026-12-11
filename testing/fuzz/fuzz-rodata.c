// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The .rodata view of a .upatch, as bpm info data reads it unverified,
 * its variables, as an attach script gets them, and the types of its
 * maps, which the entries of a script's plan are encoded by.
 */

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>

#include <bpf/btf.h>

#include "fuzz.h"
#include "upatch.h"
#include "upatch_rodata.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	int fd = open("/dev/null", O_WRONLY | O_CLOEXEC);

	if (fd < 0 || dup2(fd, STDOUT_FILENO) < 0)
		abort();
	close(fd);
	return 0;
}

/* Every variable lies in the data of the upatch, and no name comes twice. */
static void check_vars(const struct upatch *u, struct btf *btf)
{
	const __u8 *data = upatch_data(u);
	struct rodata_vars vars;
	__u32 i;

	if (upatch_rodata_vars(u, btf, &vars))
		return;
	for (i = 0; i < vars.nr; i++) {
		const struct rodata_var *var = &vars.vars[i];

		if (var->bytes < data ||
		    (size_t)(var->bytes - data) > u->hdr.data_len ||
		    var->size > u->hdr.data_len - (size_t)(var->bytes - data))
			abort();
		if (i && strcmp(vars.vars[i - 1].name, var->name) >= 0)
			abort();
	}
	upatch_rodata_vars_free(&vars);
}

/* The type a map has for its keys or its values is none or one of the BTF. */
static void check_map_types(const struct btf *btf)
{
	static const char *const names[] = {
		"rules", "by_index", "sized", "long_named_map_", "fuzz_map",
	};
	__u32 key, value;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(names); i++) {
		if (upatch_btf_map_types(btf, names[i], &key, &value))
			continue;
		if (key >= btf__type_cnt(btf) || value >= btf__type_cnt(btf))
			abort();
	}
}

static void check_btf(const struct upatch *u)
{
	struct btf *btf;

	if (upatch_btf(u, &btf))
		return;
	check_vars(u, btf);
	check_map_types(btf);
	upatch_btf_free(btf);
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	struct rodata_range range;
	struct upatch u;
	__u32 offset;

	if (upatch_open_memory(data, size, &u))
		return 0;
	check_btf(&u);
	if (!upatch_rodata_data_offset(&u, &offset) &&
	    offset != u.hdr.rodata_data_off)
		abort();
	if (!upatch_rodata_symbol_range(&u, "fuzz_limits", &range) &&
	    (range.offset > u.hdr.data_len ||
	     range.size > u.hdr.data_len - range.offset))
		abort();
	if (!upatch_rodata_print(&u, "fuzz", false))
		fflush(stdout);
	if (!upatch_rodata_print(&u, "fuzz", true))
		fflush(stdout);
	upatch_close(&u);
	return 0;
}

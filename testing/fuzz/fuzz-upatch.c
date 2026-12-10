// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * upatch_open() on a .upatch container, its decoder table and its
 * attach script, whose sources, section names and the upatch names of
 * its orders lie end to end inside the file.
 */

#include <stdlib.h>

#include "fuzz.h"
#include "upatch.h"

static void attach_script_lies_in_the_file(const struct upatch *u)
{
	const __u8 *end = u->map + u->map_size, *next = NULL;
	struct upatch_attach_script_view script;
	struct upatch_attach_program_view prog;
	struct upatch_attach_order_view order;
	struct upatch_attach_source_view src;
	__u32 i;

	if (upatch_attach_script_view(u, &script))
		return;
	for (i = 0; !upatch_attach_source_view(u, i, &src); i++) {
		const __u8 *source = (const __u8 *)src.source;

		if (source < u->map || source > end || !src.source_len ||
		    src.source_len > (size_t)(end - source) ||
		    (next && source != next))
			abort();
		next = source + src.source_len;
	}
	if (i != script.nr_sources || !i)
		abort();
	for (i = 0; !upatch_attach_program_view(u, i, &prog); i++) {
		const __u8 *section = (const __u8 *)prog.section;

		if (section != next || !prog.section_len ||
		    prog.section_len > (size_t)(end - section) ||
		    !prog.name[0] || !memchr(prog.name, '\0', sizeof(prog.name)))
			abort();
		next = section + prog.section_len;
	}
	if (i != script.nr_programs)
		abort();
	for (i = 0; !upatch_attach_order_view(u, i, &order); i++) {
		const __u8 *name = (const __u8 *)order.upatch;
		const __u8 *nul;

		if (name != next || order.program >= script.nr_programs)
			abort();
		nul = memchr(name, '\0', (size_t)(end - name));
		if (!nul || nul == name || !upatch_name_valid(order.upatch))
			abort();
		next = nul + 1;
	}
	if (i != script.nr_orders)
		abort();
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	struct prog_spec *specs;
	struct upatch u;
	const void *attach;
	__u32 attach_len, jar_len;
	char path[64];
	int fd;

	fd = fuzz_file(data, size, path, sizeof(path));
	if (fd < 0)
		return 0;
	if (!upatch_open(path, &u)) {
		attach = upatch_signed_attach(&u, &attach_len);
		if (attach &&
		    !prog_specs_parse(attach, attach_len, u.hdr.nr_maps,
				      u.hdr.nr_progs, &specs))
			prog_specs_free(specs, u.hdr.nr_progs);
		upatch_signed_name(&u);
		upatch_signed_unload_payload(&u);
		upatch_is_unload(&u);
		upatch_signed_type(&u);
		upatch_signed_jar(&u, &jar_len);
		if (upatch_has_decoders(&u)) {
			struct upatch_decoder_view d;

			for (__u32 i = 0; !upatch_decoder_view(&u, i, &d); i++)
				;
		}
		attach_script_lies_in_the_file(&u);
		upatch_close(&u);
	}
	close(fd);
	return 0;
}

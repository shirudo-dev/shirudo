// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * upatch_open() on a .upatch container, its decoder table and the builds
 * of a klp load, each of whose modules lies inside the file.
 */

#include <stdlib.h>

#include "fuzz.h"
#include "upatch.h"

static void klp_builds_walk(const struct upatch *u)
{
	const __u8 *end = u->map + u->map_size;
	struct upatch_klp_view b;
	__u32 flags;

	upatch_klp_builds(u, &flags);
	for (__u32 i = 0; !upatch_klp_build(u, i, &b); i++) {
		const __u8 *module = b.module;

		if (module < u->map || module > end ||
		    b.module_len > (size_t)(end - module) ||
		    !b.build_id_len || b.build_id_len > UPATCH_BUILD_ID_MAX ||
		    !memchr(b.release, '\0', UPATCH_KLP_RELEASE_MAX))
			abort();
	}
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
		klp_builds_walk(&u);
		if (upatch_has_decoders(&u)) {
			struct upatch_decoder_view d;

			for (__u32 i = 0; !upatch_decoder_view(&u, i, &d); i++)
				;
		}
		upatch_close(&u);
	}
	close(fd);
	return 0;
}

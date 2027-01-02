// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * upatch_open() on a .upatch container, and its decoder table, and
 * upatch_read_header() on the same file: whatever the whole container
 * parses to, the header alone reads the same. The Java index is built
 * from the header and the jars from the whole container (U21 in the
 * threat model); this holds the two to the same header wherever the
 * whole container parses.
 */

#include <stdlib.h>
#include <string.h>

#include "fuzz.h"
#include "upatch.h"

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
		struct upatch_host_header h;

		if (upatch_read_header(fd, &h) || memcmp(&h, &u.hdr, sizeof(h)))
			abort();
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
		upatch_close(&u);
	}
	close(fd);
	return 0;
}

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The recording of an attach script's dumps and build IDs, as the replay
 * of a file from another machine reads it.
 */

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include <shirudo/byteorder.h>

#include "attach_recording.h"

static bool inside(const __u8 *data, size_t size, const __u8 *at, size_t len)
{
	return at >= data && (size_t)(at - data) <= size &&
	       len <= size - (size_t)(at - data);
}

/* A dump lies in the input, and its answers end where they are said to. */
static void check_dump(const __u8 *data, size_t size,
		       const struct attach_recorded_dump *dump)
{
	size_t off = 0;
	__u32 i;

	if (dump->request_len > ATTACH_RECORDING_REQUEST_MAX ||
	    !inside(data, size, dump->request, dump->request_len) ||
	    !inside(data, size, dump->answers, dump->answers_len))
		abort();
	for (i = 0; i < dump->nr_answers; i++) {
		if (dump->answers_len - off < sizeof(__le32))
			abort();
		off += sizeof(__le32);
		if (get_le32(dump->answers + off - sizeof(__le32)) >
		    dump->answers_len - off)
			abort();
		off += get_le32(dump->answers + off - sizeof(__le32));
	}
	if (off != dump->answers_len)
		abort();
}

/* A build ID lies in the input, under a path a script may name. */
static void check_build_id(const __u8 *data, size_t size,
			   const struct attach_recorded_build_id *id)
{
	if (!id->path_len || id->path_len > ATTACH_RECORDING_PATH_MAX ||
	    id->id_len > ATTACH_RECORDING_BUILD_ID_MAX ||
	    !inside(data, size, (const __u8 *)id->path, id->path_len) ||
	    !inside(data, size, id->id, id->id_len))
		abort();
	if (id->path[0] != '/' || memchr(id->path, 0, id->path_len))
		abort();
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	struct attach_recorder recorder = {};
	struct attach_recording rec;
	const __u8 *bytes;
	size_t len;
	__u32 i;

	if (attach_recording_parse(data, size, &rec)) {
		if (rec.nr_dumps || rec.nr_build_ids)
			abort();
		return 0;
	}
	if (rec.nr_dumps > ATTACH_RECORDING_DUMPS_MAX ||
	    rec.nr_build_ids > ATTACH_RECORDING_BUILD_IDS_MAX)
		abort();
	for (i = 0; i < rec.nr_dumps; i++) {
		const struct attach_recorded_dump *dump = &rec.dumps[i];

		check_dump(data, size, dump);
		attach_recorder_dump(&recorder, dump->protocol, dump->type,
				     dump->request, dump->request_len,
				     dump->answers, dump->answers_len,
				     dump->nr_answers);
		if (!attach_recording_answer(&rec, dump->protocol, dump->type,
					     dump->request, dump->request_len))
			abort();
	}
	for (i = 0; i < rec.nr_build_ids; i++) {
		const struct attach_recorded_build_id *id = &rec.build_ids[i];

		check_build_id(data, size, id);
		attach_recorder_build_id(&recorder, id->path, id->path_len,
					 id->id, id->id_len);
		if (!attach_recording_build_id(&rec, id->path, id->path_len))
			abort();
	}
	/* A recording has one form: what was read is written as the same bytes. */
	if (attach_recorder_bytes(&recorder, &bytes, &len) || len != size ||
	    memcmp(bytes, data, size))
		abort();
	attach_recorder_free(&recorder);
	return 0;
}

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * parse_build_id() of util/attach_recording.c, which reads one build ID
 * record of an attach recording, on every record of LEN bytes: the path
 * is absolute, holds no NUL and lies inside the record, the build ID of
 * at most 64 bytes follows it and ends the record, and a refusal is
 * -EBADMSG. A build ID attach_recording_build_id() hands a run is one of
 * the recording, with a path of the length asked for.
 */

#include "proof.h"
#include "../../../util/malloc.c"
#include "../../../util/attach_recording.c"

#define NR_BUILD_IDS	2

static bool read_build_id(struct attach_recorded_build_id *id)
{
	const __u8 *record = any_bytes(LEN);
	struct reader body = { .at = record, .len = LEN };
	__u32 i;
	int ret;

	ret = parse_build_id(body, id);
	if (ret) {
		__CPROVER_assert(ret == -EBADMSG, "a refusal is -EBADMSG");
		return false;
	}
	__CPROVER_assert(id->path_len && id->path_len <= ATTACH_RECORDING_PATH_MAX,
			 "a path a file can have");
	__CPROVER_assert(id->id_len <= ATTACH_RECORDING_BUILD_ID_MAX,
			 "a build ID shirudo takes");
	__CPROVER_assert((const __u8 *)id->path ==
			 record + sizeof(struct attach_record_build_id),
			 "the path behind the lengths");
	__CPROVER_assert(id->id == (const __u8 *)id->path + id->path_len,
			 "the build ID behind its path");
	__CPROVER_assert(id->id + id->id_len == record + LEN,
			 "the build ID ends the record");
	__CPROVER_assert(id->path[0] == '/', "an absolute path");
	__CPROVER_assume(i < id->path_len);
	__CPROVER_assert(id->path[i], "a path without a NUL");
	return true;
}

void harness(void)
{
	const struct attach_recorded_build_id *id;
	struct attach_recording rec = {};
	char path[2];
	__u32 nr, i;
	size_t len;

	__CPROVER_assume(nr <= NR_BUILD_IDS);
	for (i = 0; i < nr; i++) {
		if (!read_build_id(&rec.build_ids[i]))
			return;
	}
	rec.nr_build_ids = nr;
	__CPROVER_assume(len <= sizeof(path));
	id = attach_recording_build_id(&rec, path, len);
	if (!id)
		return;
	__CPROVER_assert(id >= rec.build_ids && id < rec.build_ids + rec.nr_build_ids,
			 "a build ID of the recording");
	__CPROVER_assert(id->path_len == len, "the build ID of the path");
}

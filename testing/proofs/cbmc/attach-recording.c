// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * attach_recording_parse() of util/attach_recording.c, which reads the
 * recording of an attach script's dumps from another machine, on every
 * file of LEN bytes: the request and the answers of each dump it returns
 * lie inside the file, each answer ends inside the answers of its dump
 * and the last one where they end, the last dump ends the file, and a
 * refusal is -EBADMSG. A dump attach_recording_answer() hands a run is
 * one of those the file holds.
 */

#include "proof.h"
#include "../../../util/malloc.c"
#include "../../../util/attach_recording.c"

static bool inside(const __u8 *file, const __u8 *at, size_t len)
{
	return at >= file && (size_t)(at - file) <= LEN &&
	       len <= LEN - (size_t)(at - file);
}

static void check_dump(const __u8 *file,
		       const struct attach_recorded_dump *dump)
{
	size_t off = 0;
	__u32 i;

	__CPROVER_assert(dump->request_len <= ATTACH_RECORDING_REQUEST_MAX,
			 "a request a script may send");
	__CPROVER_assert(inside(file, dump->request, dump->request_len),
			 "the request inside the file");
	__CPROVER_assert(inside(file, dump->answers, dump->answers_len),
			 "the answers inside the file");
	for (i = 0; i < dump->nr_answers; i++) {
		__CPROVER_assert(dump->answers_len - off >= sizeof(__le32),
				 "the length of an answer inside the answers");
		off += sizeof(__le32);
		__CPROVER_assert(get_le32(dump->answers + off - sizeof(__le32)) <=
				 dump->answers_len - off,
				 "an answer inside the answers");
		off += get_le32(dump->answers + off - sizeof(__le32));
	}
	__CPROVER_assert(off == dump->answers_len,
			 "the last answer ends the answers");
}

void harness(void)
{
	const __u8 *file = any_bytes(LEN);
	const struct attach_recorded_dump *given;
	struct attach_recording rec;
	__u32 protocol, type, i;
	__u8 request[2];
	size_t len;
	int ret;

	ret = attach_recording_parse(file, LEN, &rec);
	if (ret) {
		__CPROVER_assert(ret == -EBADMSG, "a refusal is -EBADMSG");
		return;
	}
	__CPROVER_assert(rec.nr_dumps <= ATTACH_RECORDING_DUMPS_MAX,
			 "no more dumps than a run asks for");
	for (i = 0; i < rec.nr_dumps; i++)
		check_dump(file, &rec.dumps[i]);
	if (rec.nr_dumps) {
		given = &rec.dumps[rec.nr_dumps - 1];
		__CPROVER_assert(given->answers + given->answers_len == file + LEN,
				 "the last dump ends the file");
	} else {
		__CPROVER_assert(sizeof(struct attach_recording_header) == LEN,
				 "a file without a dump is its header");
	}

	__CPROVER_assume(len <= sizeof(request));
	given = attach_recording_answer(&rec, protocol, type, request, len);
	if (!given)
		return;
	__CPROVER_assert(given >= rec.dumps && given < rec.dumps + rec.nr_dumps,
			 "a dump of the file");
	__CPROVER_assert(given->protocol == protocol && given->type == type &&
			 given->request_len == len,
			 "the dump of the request");
}

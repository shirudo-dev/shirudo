// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * attach_recording_parse() of util/attach_recording.c, which reads the
 * recording of what an attach script read on another machine, on every
 * file of LEN bytes that says it holds at most two records or more than
 * a recording may: the request and the answers of each dump it returns
 * lie inside the file, each answer ends inside the answers of its dump
 * and the last one where they end, each record is of its kind and
 * starts where the one before it ends, the dumps before the build IDs,
 * the last record ends the file, and a refusal is -EBADMSG and leaves no
 * record. A dump attach_recording_answer() hands a run is one of those
 * the file holds. attach-recording-many runs the files that count 3 to
 * 32 records, and attach-recording-build-id states what a build ID
 * record holds.
 */

#include "proof.h"
#include "../../../util/malloc.c"
#include "../../../util/attach_recording.c"

static bool inside(const __u8 *file, const __u8 *at, size_t len)
{
	return at >= file && (size_t)(at - file) <= LEN &&
	       len <= LEN - (size_t)(at - file);
}

/* The kind of the record whose bytes start at body. */
static __u32 kind_of(const __u8 *body)
{
	return get_le32(body - sizeof(struct attach_record_header) +
			offsetof(struct attach_record_header, kind));
}

static void check_dump(const __u8 *file,
		       const struct attach_recorded_dump *dump)
{
	size_t off = 0;
	__u32 i;

	__CPROVER_assert(kind_of(dump->request - sizeof(struct attach_record_dump)) ==
			 ATTACH_RECORD_DUMP, "a record of the dump kind");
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

/*
 * A third record makes every loop longer: attach-recording-many runs the
 * files whose header counts one, with the bounds they need.
 */
#ifndef MANY_RECORDS
#define MANY_RECORDS	false
#endif

static bool counts_many(const __u8 *file)
{
	__u32 nr = get_le32(file + offsetof(struct attach_recording_header, nr_records));

	return nr > 2 && nr <= ATTACH_RECORDING_DUMPS_MAX + ATTACH_RECORDING_BUILD_IDS_MAX;
}

/* Where the records end: the dumps, then the build IDs behind them. */
static const __u8 *check_records(const __u8 *file,
				 const struct attach_recording *rec)
{
	const __u8 *end = file + sizeof(struct attach_recording_header);
	__u32 i;

	__CPROVER_assert(rec->nr_dumps <= ATTACH_RECORDING_DUMPS_MAX,
			 "no more dumps than a run asks for");
	__CPROVER_assert(rec->nr_build_ids <= ATTACH_RECORDING_BUILD_IDS_MAX,
			 "no more build IDs than a run asks for");
	for (i = 0; i < rec->nr_dumps; i++) {
		__CPROVER_assert(rec->dumps[i].request == end +
				 sizeof(struct attach_record_header) +
				 sizeof(struct attach_record_dump),
				 "a dump behind the header and the dumps before it");
		check_dump(file, &rec->dumps[i]);
		end = rec->dumps[i].answers + rec->dumps[i].answers_len;
	}
	for (i = 0; i < rec->nr_build_ids; i++) {
		__CPROVER_assert((const __u8 *)rec->build_ids[i].path == end +
				 sizeof(struct attach_record_header) +
				 sizeof(struct attach_record_build_id),
				 "a build ID behind the dumps and the build IDs before it");
		__CPROVER_assert(kind_of(end + sizeof(struct attach_record_header)) ==
				 ATTACH_RECORD_BUILD_ID,
				 "a record of the build ID kind");
		end = rec->build_ids[i].id + rec->build_ids[i].id_len;
	}
	return end;
}

void harness(void)
{
	const __u8 *file = any_bytes(LEN);
	const struct attach_recorded_dump *given;
	struct attach_recording rec;
	__u32 protocol, type;
	__u8 request[2];
	size_t len;
	int ret;

	if (sizeof(struct attach_recording_header) <= LEN)
		__CPROVER_assume(counts_many(file) == MANY_RECORDS);
	ret = attach_recording_parse(file, LEN, &rec);
	if (ret) {
		__CPROVER_assert(ret == -EBADMSG, "a refusal is -EBADMSG");
		__CPROVER_assert(!rec.nr_dumps && !rec.nr_build_ids,
				 "a refused file leaves no record");
		return;
	}
	__CPROVER_assert(check_records(file, &rec) == file + LEN,
			 "the last record ends the file");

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

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The recording of an attach script's netlink dumps: its writer, and the
 * reader of a file from another machine.
 */

#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>
#include <shirudo/overflow.h>

#include "attach_recording.h"
#include "malloc.h"

#define RECORDER_ROOM_MIN	4096u

/* What is left of the bytes a reader has not taken yet. */
struct reader {
	const __u8	*at;
	size_t		len;
};

static const __u8 *reader_take(struct reader *reader, size_t len)
{
	const __u8 *taken = reader->at;

	if (len > reader->len)
		return NULL;
	reader->at += len;
	reader->len -= len;
	return taken;
}

/* The answers end where the record does, and none is cut short. */
static bool answers_fit(struct reader body, __u32 nr_answers)
{
	__u32 i;

	for (i = 0; i < nr_answers; i++) {
		const __u8 *size = reader_take(&body, sizeof(__le32));

		if (!size || !reader_take(&body, get_le32(size)))
			return false;
	}
	return !body.len;
}

static int parse_dump(struct reader body, struct attach_recorded_dump *dump)
{
	const __u8 *head = reader_take(&body, sizeof(struct attach_record_dump));

	if (!head)
		return -EBADMSG;
	dump->protocol = get_le32(head + offsetof(struct attach_record_dump, protocol));
	dump->type = get_le32(head + offsetof(struct attach_record_dump, type));
	dump->request_len = get_le32(head + offsetof(struct attach_record_dump, request_len));
	dump->nr_answers = get_le32(head + offsetof(struct attach_record_dump, nr_answers));
	if (dump->request_len > ATTACH_RECORDING_REQUEST_MAX)
		return -EBADMSG;
	dump->request = reader_take(&body, dump->request_len);
	if (!dump->request || !answers_fit(body, dump->nr_answers))
		return -EBADMSG;
	dump->answers = body.at;
	dump->answers_len = body.len;
	return 0;
}

int attach_recording_parse(const __u8 *bytes, size_t len,
			   struct attach_recording *rec)
{
	struct reader file = { .at = bytes, .len = len };
	const __u8 *head;
	__u32 nr, i;
	int ret;

	*rec = (struct attach_recording){};
	if (len > ATTACH_RECORDING_BYTES_MAX)
		return -EBADMSG;
	head = reader_take(&file, sizeof(struct attach_recording_header));
	if (!head ||
	    get_le32(head + offsetof(struct attach_recording_header, magic)) !=
	    ATTACH_RECORDING_MAGIC ||
	    get_le32(head + offsetof(struct attach_recording_header, version)) !=
	    ATTACH_RECORDING_VERSION)
		return -EBADMSG;
	nr = get_le32(head + offsetof(struct attach_recording_header, nr_records));
	if (nr > ATTACH_RECORDING_DUMPS_MAX)
		return -EBADMSG;
	for (i = 0; i < nr; i++) {
		struct reader body;

		head = reader_take(&file, sizeof(struct attach_record_header));
		if (!head ||
		    get_le32(head + offsetof(struct attach_record_header, kind)) !=
		    ATTACH_RECORD_DUMP)
			return -EBADMSG;
		body.len = get_le32(head + offsetof(struct attach_record_header, len));
		body.at = reader_take(&file, body.len);
		if (!body.at)
			return -EBADMSG;
		ret = parse_dump(body, &rec->dumps[i]);
		if (ret)
			return ret;
	}
	if (file.len)
		return -EBADMSG;
	rec->nr_dumps = nr;
	return 0;
}

static bool dump_answers_request(const struct attach_recorded_dump *dump,
				 __u32 protocol, __u32 type,
				 const void *request, size_t request_len)
{
	return dump->protocol == protocol && dump->type == type &&
	       dump->request_len == request_len &&
	       !memcmp(dump->request, request, request_len);
}

/*
 * Which of the nr records a run is given, of those that answer what it
 * asks: the first one the first time, the next one the next time, and
 * the last one from then on. given counts by the first of them. nr when
 * no record answers.
 */
static __u32 next_answer(const bool *answers, __u32 nr, __u32 *given)
{
	__u32 first = 0, last = nr, seen = 0, i;

	for (i = 0; i < nr; i++) {
		if (!answers[i])
			continue;
		if (last == nr)
			first = i;
		last = i;
		if (seen++ == given[first]) {
			given[first]++;
			return i;
		}
	}
	return last;
}

const struct attach_recorded_dump *
attach_recording_answer(struct attach_recording *rec, __u32 protocol,
			__u32 type, const void *request, size_t request_len)
{
	bool answers[ATTACH_RECORDING_DUMPS_MAX];
	__u32 i;

	for (i = 0; i < rec->nr_dumps; i++)
		answers[i] = dump_answers_request(&rec->dumps[i], protocol, type,
						  request, request_len);
	i = next_answer(answers, rec->nr_dumps, rec->given);
	return i < rec->nr_dumps ? &rec->dumps[i] : NULL;
}

static int recorder_room(struct attach_recorder *rec, size_t more)
{
	size_t need, cap;
	__u8 *grown;

	if (check_add_overflow(rec->len, more, &need) ||
	    need > ATTACH_RECORDING_BYTES_MAX)
		return -E2BIG;
	if (need <= rec->cap)
		return 0;
	cap = max(need, max(rec->cap * 2, (size_t)RECORDER_ROOM_MIN));
	grown = xreallocarray(rec->bytes, rec->cap, cap, 1);
	if (!grown)
		return -ENOMEM;
	rec->bytes = grown;
	rec->cap = cap;
	return 0;
}

static void recorder_put(struct attach_recorder *rec, const void *bytes,
			 size_t len)
{
	if (len)
		memcpy(rec->bytes + rec->len, bytes, len);
	rec->len += len;
}

static void recorder_put_le32(struct attach_recorder *rec, __u32 value)
{
	put_le32(rec->bytes + rec->len, value);
	rec->len += sizeof(__le32);
}

/* A recording starts with its header, whose count attach_recorder_bytes() sets. */
static int recorder_start(struct attach_recorder *rec)
{
	int ret;

	if (rec->len)
		return 0;
	ret = recorder_room(rec, sizeof(struct attach_recording_header));
	if (ret)
		return ret;
	recorder_put_le32(rec, ATTACH_RECORDING_MAGIC);
	recorder_put_le32(rec, ATTACH_RECORDING_VERSION);
	recorder_put_le32(rec, 0);
	return 0;
}

static int dump_room(struct attach_recorder *rec, size_t request_len,
		     size_t answers_len, size_t *body)
{
	int ret;

	*body = sizeof(struct attach_record_dump);
	if (rec->nr_records == ATTACH_RECORDING_DUMPS_MAX ||
	    request_len > ATTACH_RECORDING_REQUEST_MAX ||
	    check_add_overflow(*body, request_len, body) ||
	    check_add_overflow(*body, answers_len, body) ||
	    *body > ATTACH_RECORDING_BYTES_MAX)
		return -E2BIG;
	ret = recorder_start(rec);
	if (ret)
		return ret;
	return recorder_room(rec, sizeof(struct attach_record_header) + *body);
}

void attach_recorder_dump(struct attach_recorder *rec, __u32 protocol,
			  __u32 type, const void *request, size_t request_len,
			  const __u8 *answers, size_t answers_len,
			  __u32 nr_answers)
{
	size_t body;

	if (rec->err)
		return;
	rec->err = dump_room(rec, request_len, answers_len, &body);
	if (rec->err)
		return;
	recorder_put_le32(rec, ATTACH_RECORD_DUMP);
	recorder_put_le32(rec, (__u32)body);
	recorder_put_le32(rec, protocol);
	recorder_put_le32(rec, type);
	recorder_put_le32(rec, (__u32)request_len);
	recorder_put_le32(rec, nr_answers);
	recorder_put(rec, request, request_len);
	recorder_put(rec, answers, answers_len);
	rec->nr_records++;
}

int attach_recorder_bytes(struct attach_recorder *rec, const __u8 **bytes,
			  size_t *len)
{
	int ret = rec->err ? rec->err : recorder_start(rec);

	if (ret)
		return ret;
	put_le32(rec->bytes + offsetof(struct attach_recording_header, nr_records),
		 rec->nr_records);
	*bytes = rec->bytes;
	*len = rec->len;
	return 0;
}

void attach_recorder_free(struct attach_recorder *rec)
{
	xfree(rec->bytes, rec->cap);
	*rec = (struct attach_recorder){};
}

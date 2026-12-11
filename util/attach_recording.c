// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The recording of what an attach script read of a node, its netlink
 * dumps and the build IDs of files: its writer, and the reader of a file
 * from another machine.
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

static bool path_recordable(const char *path, size_t len)
{
	return len && len <= ATTACH_RECORDING_PATH_MAX && path[0] == '/' &&
	       !memchr(path, 0, len);
}

static int parse_build_id(struct reader body, struct attach_recorded_build_id *id)
{
	const __u8 *head = reader_take(&body, sizeof(struct attach_record_build_id));

	if (!head)
		return -EBADMSG;
	id->path_len = get_le32(head + offsetof(struct attach_record_build_id, path_len));
	id->id_len = get_le32(head + offsetof(struct attach_record_build_id, id_len));
	if (id->id_len > ATTACH_RECORDING_BUILD_ID_MAX)
		return -EBADMSG;
	id->path = (const char *)reader_take(&body, id->path_len);
	id->id = reader_take(&body, id->id_len);
	if (!id->path || !id->id || body.len ||
	    !path_recordable(id->path, id->path_len))
		return -EBADMSG;
	return 0;
}

/* The kind of the record that what is left of the file starts with, 0 without one. */
static __u32 next_kind(struct reader file)
{
	const __u8 *head = reader_take(&file, sizeof(struct attach_record_header));

	return head ? get_le32(head + offsetof(struct attach_record_header, kind)) : 0;
}

static bool take_record(struct reader *file, struct reader *body)
{
	const __u8 *head = reader_take(file, sizeof(struct attach_record_header));

	if (!head)
		return false;
	body->len = get_le32(head + offsetof(struct attach_record_header, len));
	body->at = reader_take(file, body->len);
	return body->at;
}

/* The dump records that the file starts with, at most nr: how many, or -EBADMSG. */
static int parse_dumps(struct reader *file, __u32 nr, struct attach_recording *rec)
{
	struct reader body;
	__u32 i;

	for (i = 0; i < nr && next_kind(*file) == ATTACH_RECORD_DUMP; i++) {
		if (i == ATTACH_RECORDING_DUMPS_MAX || !take_record(file, &body) ||
		    parse_dump(body, &rec->dumps[i]))
			return -EBADMSG;
	}
	return (int)i;
}

/* The nr records behind the dumps, each a build ID. */
static int parse_build_ids(struct reader *file, __u32 nr, struct attach_recording *rec)
{
	struct reader body;
	__u32 i;

	for (i = 0; i < nr; i++) {
		if (i == ATTACH_RECORDING_BUILD_IDS_MAX ||
		    next_kind(*file) != ATTACH_RECORD_BUILD_ID ||
		    !take_record(file, &body) ||
		    parse_build_id(body, &rec->build_ids[i]))
			return -EBADMSG;
	}
	return 0;
}

static int parse_records(struct reader file, struct attach_recording *rec)
{
	const __u8 *head = reader_take(&file, sizeof(struct attach_recording_header));
	__u32 nr;
	int ret;

	if (!head ||
	    get_le32(head + offsetof(struct attach_recording_header, magic)) !=
	    ATTACH_RECORDING_MAGIC ||
	    get_le32(head + offsetof(struct attach_recording_header, version)) !=
	    ATTACH_RECORDING_VERSION)
		return -EBADMSG;
	nr = get_le32(head + offsetof(struct attach_recording_header, nr_records));
	if (nr > ATTACH_RECORDING_DUMPS_MAX + ATTACH_RECORDING_BUILD_IDS_MAX)
		return -EBADMSG;
	ret = parse_dumps(&file, nr, rec);
	if (ret < 0)
		return ret;
	rec->nr_dumps = (__u32)ret;
	rec->nr_build_ids = nr - rec->nr_dumps;
	ret = parse_build_ids(&file, rec->nr_build_ids, rec);
	if (ret)
		return ret;
	return file.len ? -EBADMSG : 0;
}

int attach_recording_parse(const __u8 *bytes, size_t len,
			   struct attach_recording *rec)
{
	struct reader file = { .at = bytes, .len = len };
	int ret;

	*rec = (struct attach_recording){};
	if (len > ATTACH_RECORDING_BYTES_MAX)
		return -EBADMSG;
	ret = parse_records(file, rec);
	if (ret)
		*rec = (struct attach_recording){};
	return ret;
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

static bool build_id_of_path(const struct attach_recorded_build_id *id,
			     const char *path, size_t path_len)
{
	return id->path_len == path_len && !memcmp(id->path, path, path_len);
}

const struct attach_recorded_build_id *
attach_recording_build_id(struct attach_recording *rec, const char *path,
			  size_t path_len)
{
	bool answers[ATTACH_RECORDING_BUILD_IDS_MAX];
	__u32 i;

	for (i = 0; i < rec->nr_build_ids; i++)
		answers[i] = build_id_of_path(&rec->build_ids[i], path, path_len);
	i = next_answer(answers, rec->nr_build_ids, rec->ids_given);
	return i < rec->nr_build_ids ? &rec->build_ids[i] : NULL;
}

static int records_room(struct attach_records *recs, size_t more)
{
	size_t need, cap;
	__u8 *grown;

	if (check_add_overflow(recs->len, more, &need) ||
	    need > ATTACH_RECORDING_BYTES_MAX)
		return -E2BIG;
	if (need <= recs->cap)
		return 0;
	cap = max(need, max(recs->cap * 2, (size_t)RECORDER_ROOM_MIN));
	grown = xreallocarray(recs->bytes, recs->cap, cap, 1);
	if (!grown)
		return -ENOMEM;
	recs->bytes = grown;
	recs->cap = cap;
	return 0;
}

static void records_put(struct attach_records *recs, const void *bytes,
			size_t len)
{
	if (len)
		memcpy(recs->bytes + recs->len, bytes, len);
	recs->len += len;
}

static void records_put_le32(struct attach_records *recs, __u32 value)
{
	put_le32(recs->bytes + recs->len, value);
	recs->len += sizeof(__le32);
}

/* A recording starts with its header, whose count attach_recorder_bytes() sets. */
static int recorder_start(struct attach_recorder *rec)
{
	struct attach_records *dumps = &rec->dumps;
	int ret;

	if (dumps->len)
		return 0;
	ret = records_room(dumps, sizeof(struct attach_recording_header));
	if (ret)
		return ret;
	records_put_le32(dumps, ATTACH_RECORDING_MAGIC);
	records_put_le32(dumps, ATTACH_RECORDING_VERSION);
	records_put_le32(dumps, 0);
	return 0;
}

static int dump_room(struct attach_recorder *rec, size_t request_len,
		     size_t answers_len, size_t *body)
{
	int ret;

	*body = sizeof(struct attach_record_dump);
	if (rec->dumps.count == ATTACH_RECORDING_DUMPS_MAX ||
	    request_len > ATTACH_RECORDING_REQUEST_MAX ||
	    check_add_overflow(*body, request_len, body) ||
	    check_add_overflow(*body, answers_len, body) ||
	    *body > ATTACH_RECORDING_BYTES_MAX)
		return -E2BIG;
	ret = recorder_start(rec);
	if (ret)
		return ret;
	return records_room(&rec->dumps, sizeof(struct attach_record_header) + *body);
}

void attach_recorder_dump(struct attach_recorder *rec, __u32 protocol,
			  __u32 type, const void *request, size_t request_len,
			  const __u8 *answers, size_t answers_len,
			  __u32 nr_answers)
{
	struct attach_records *dumps = &rec->dumps;
	size_t body;

	if (rec->err)
		return;
	rec->err = dump_room(rec, request_len, answers_len, &body);
	if (rec->err)
		return;
	records_put_le32(dumps, ATTACH_RECORD_DUMP);
	records_put_le32(dumps, (__u32)body);
	records_put_le32(dumps, protocol);
	records_put_le32(dumps, type);
	records_put_le32(dumps, (__u32)request_len);
	records_put_le32(dumps, nr_answers);
	records_put(dumps, request, request_len);
	records_put(dumps, answers, answers_len);
	dumps->count++;
}

static int build_id_room(struct attach_records *ids, const char *path,
			 size_t path_len, __u32 id_len, size_t *body)
{
	if (!path_recordable(path, path_len))
		return -EINVAL;
	if (ids->count == ATTACH_RECORDING_BUILD_IDS_MAX ||
	    id_len > ATTACH_RECORDING_BUILD_ID_MAX)
		return -E2BIG;
	*body = sizeof(struct attach_record_build_id) + path_len + id_len;
	return records_room(ids, sizeof(struct attach_record_header) + *body);
}

void attach_recorder_build_id(struct attach_recorder *rec, const char *path,
			      size_t path_len, const __u8 *id, __u32 id_len)
{
	struct attach_records *ids = &rec->build_ids;
	size_t body;

	if (rec->err)
		return;
	rec->err = build_id_room(ids, path, path_len, id_len, &body);
	if (rec->err)
		return;
	records_put_le32(ids, ATTACH_RECORD_BUILD_ID);
	records_put_le32(ids, (__u32)body);
	records_put_le32(ids, (__u32)path_len);
	records_put_le32(ids, id_len);
	records_put(ids, path, path_len);
	records_put(ids, id, id_len);
	ids->count++;
}

int attach_recorder_bytes(struct attach_recorder *rec, const __u8 **bytes,
			  size_t *len)
{
	struct attach_records *dumps = &rec->dumps, *ids = &rec->build_ids;
	int ret = rec->err ? rec->err : recorder_start(rec);

	if (!ret)
		ret = records_room(dumps, ids->len);
	if (ret)
		return ret;
	/*
	 * Behind the dumps without joining them, so that a dump recorded
	 * after this call still goes before the build IDs.
	 */
	if (ids->len)
		memcpy(dumps->bytes + dumps->len, ids->bytes, ids->len);
	put_le32(dumps->bytes + offsetof(struct attach_recording_header, nr_records),
		 dumps->count + ids->count);
	*bytes = dumps->bytes;
	*len = dumps->len + ids->len;
	return 0;
}

void attach_recorder_free(struct attach_recorder *rec)
{
	xfree(rec->dumps.bytes, rec->dumps.cap);
	xfree(rec->build_ids.bytes, rec->build_ids.cap);
	*rec = (struct attach_recorder){};
}

// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>

#include "attach_recording.h"
#include "malloc.h"
#include "unit.h"

/* Two answers, of three bytes and of none, each behind its length. */
static const __u8 two_answers[] = { 3, 0, 0, 0, 'a', 'b', 'c', 0, 0, 0, 0 };
static const __u8 one_answer[] = { 1, 0, 0, 0, 'z' };

/* A recording of a link dump asked twice and an address dump between them. */
static const __u8 *three_dumps(struct attach_recorder *rec, size_t *len)
{
	const __u8 *bytes = NULL;

	attach_recorder_dump(rec, 0, 18, "ask", 3, two_answers,
			     sizeof(two_answers), 2);
	attach_recorder_dump(rec, 0, 22, "", 0, NULL, 0, 0);
	attach_recorder_dump(rec, 0, 18, "ask", 3, one_answer,
			     sizeof(one_answer), 1);
	ASSERT_EQ(attach_recorder_bytes(rec, &bytes, len), 0);
	return bytes;
}

static void what_a_recorder_writes_reads_back(void)
{
	struct attach_recorder recorder = {};
	struct attach_recording rec;
	const __u8 *bytes;
	size_t len;

	bytes = three_dumps(&recorder, &len);
	ASSERT_EQ(attach_recording_parse(bytes, len, &rec), 0);
	ASSERT_UEQ(rec.nr_dumps, 3);
	EXPECT_UEQ(rec.dumps[0].protocol, 0);
	EXPECT_UEQ(rec.dumps[0].type, 18);
	ASSERT_UEQ(rec.dumps[0].request_len, 3);
	EXPECT_MEMEQ(rec.dumps[0].request, "ask", 3);
	EXPECT_UEQ(rec.dumps[0].nr_answers, 2);
	ASSERT_UEQ(rec.dumps[0].answers_len, sizeof(two_answers));
	EXPECT_MEMEQ(rec.dumps[0].answers, two_answers, sizeof(two_answers));
	EXPECT_UEQ(rec.dumps[1].type, 22);
	EXPECT_UEQ(rec.dumps[1].request_len, 0);
	EXPECT_UEQ(rec.dumps[1].nr_answers, 0);
	EXPECT_UEQ(rec.dumps[1].answers_len, 0);
	EXPECT_UEQ(rec.dumps[2].nr_answers, 1);
	EXPECT_MEMEQ(rec.dumps[2].answers, one_answer, sizeof(one_answer));
	EXPECT_TRUE(rec.dumps[2].answers + sizeof(one_answer) == bytes + len);
	attach_recorder_free(&recorder);
	EXPECT_TRUE(!recorder.dumps.bytes && !recorder.dumps.len && !recorder.dumps.count);
}

static void a_recording_without_a_dump_is_its_header(void)
{
	static const __u8 header[] = { 'A', 'T', 'R', 'C', 1, 0, 0, 0, 0, 0, 0, 0 };
	struct attach_recorder recorder = {};
	struct attach_recording rec;
	const __u8 *bytes;
	size_t len;

	ASSERT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), 0);
	ASSERT_UEQ(len, sizeof(header));
	EXPECT_MEMEQ(bytes, header, sizeof(header));
	ASSERT_EQ(attach_recording_parse(bytes, len, &rec), 0);
	EXPECT_UEQ(rec.nr_dumps, 0);
	EXPECT_TRUE(!attach_recording_answer(&rec, 0, 18, "", 0));
	attach_recorder_free(&recorder);
}

static void a_request_asked_again_gets_the_next_dump_then_the_last(void)
{
	struct attach_recorder recorder = {};
	struct attach_recording rec;
	const __u8 *bytes;
	size_t len;

	bytes = three_dumps(&recorder, &len);
	ASSERT_EQ(attach_recording_parse(bytes, len, &rec), 0);
	EXPECT_TRUE(attach_recording_answer(&rec, 0, 18, "ask", 3) == &rec.dumps[0]);
	EXPECT_TRUE(attach_recording_answer(&rec, 0, 22, "", 0) == &rec.dumps[1]);
	EXPECT_TRUE(attach_recording_answer(&rec, 0, 18, "ask", 3) == &rec.dumps[2]);
	EXPECT_TRUE(attach_recording_answer(&rec, 0, 18, "ask", 3) == &rec.dumps[2]);
	EXPECT_TRUE(attach_recording_answer(&rec, 0, 22, "", 0) == &rec.dumps[1]);

	EXPECT_TRUE(!attach_recording_answer(&rec, 16, 18, "ask", 3));
	EXPECT_TRUE(!attach_recording_answer(&rec, 0, 26, "ask", 3));
	EXPECT_TRUE(!attach_recording_answer(&rec, 0, 18, "ask", 2));
	EXPECT_TRUE(!attach_recording_answer(&rec, 0, 18, "asK", 3));
	EXPECT_TRUE(!attach_recording_answer(&rec, 0, 18, "asks", 4));
	attach_recorder_free(&recorder);
}

/* A copy of the three dumps with one __le32 at off changed. */
static int parse_changed(size_t off, __u32 value)
{
	struct attach_recorder recorder = {};
	struct attach_recording rec;
	const __u8 *bytes;
	__u8 *copy;
	size_t len;
	int ret;

	bytes = three_dumps(&recorder, &len);
	copy = xmalloc(len);
	if (!copy)
		abort();
	memcpy(copy, bytes, len);
	put_le32(copy + off, value);
	ret = attach_recording_parse(copy, len, &rec);
	xfree(copy, len);
	attach_recorder_free(&recorder);
	return ret;
}

static void bytes_that_are_no_recording_are_refused(void)
{
	/* The header, then the first record: its kind and length, and its dump. */
	enum {
		MAGIC = 0, VERSION = 4, NR_RECORDS = 8, KIND = 12, LEN = 16,
		REQUEST_LEN = 28, NR_ANSWERS = 32, FIRST_ANSWER = 39,
	};
	struct attach_recorder recorder = {};
	struct attach_recording rec;
	const __u8 *bytes;
	size_t len, cut;

	EXPECT_EQ(parse_changed(MAGIC, 0x43525442), -EBADMSG);
	EXPECT_EQ(parse_changed(VERSION, 2), -EBADMSG);
	EXPECT_EQ(parse_changed(VERSION, 0), -EBADMSG);
	EXPECT_EQ(parse_changed(NR_RECORDS, 2), -EBADMSG);
	EXPECT_EQ(parse_changed(NR_RECORDS, 4), -EBADMSG);
	EXPECT_EQ(parse_changed(NR_RECORDS, 17), -EBADMSG);
	EXPECT_EQ(parse_changed(NR_RECORDS, 33), -EBADMSG);
	EXPECT_EQ(parse_changed(KIND, 0), -EBADMSG);
	EXPECT_EQ(parse_changed(KIND, 2), -EBADMSG);
	EXPECT_EQ(parse_changed(KIND, 3), -EBADMSG);
	EXPECT_EQ(parse_changed(LEN, 29), -EBADMSG);
	EXPECT_EQ(parse_changed(LEN, 31), -EBADMSG);
	EXPECT_EQ(parse_changed(LEN, 0xffffffff), -EBADMSG);
	EXPECT_EQ(parse_changed(LEN, 15), -EBADMSG);
	EXPECT_EQ(parse_changed(REQUEST_LEN, 2), -EBADMSG);
	EXPECT_EQ(parse_changed(REQUEST_LEN, 513), -EBADMSG);
	EXPECT_EQ(parse_changed(REQUEST_LEN, 0xffffffff), -EBADMSG);
	EXPECT_EQ(parse_changed(NR_ANSWERS, 1), -EBADMSG);
	EXPECT_EQ(parse_changed(NR_ANSWERS, 3), -EBADMSG);
	EXPECT_EQ(parse_changed(NR_ANSWERS, 0xffffffff), -EBADMSG);
	EXPECT_EQ(parse_changed(FIRST_ANSWER, 4), -EBADMSG);
	EXPECT_EQ(parse_changed(FIRST_ANSWER, 2), -EBADMSG);
	EXPECT_EQ(parse_changed(FIRST_ANSWER, 0xffffffff), -EBADMSG);
	EXPECT_EQ(parse_changed(FIRST_ANSWER, 3), 0);

	bytes = three_dumps(&recorder, &len);
	for (cut = 0; cut < len; cut++)
		UNIT_CHECK(0, attach_recording_parse(bytes, cut, &rec) == -EBADMSG,
			   "%zu of %zu bytes are a recording", cut, len);
	attach_recorder_free(&recorder);
}

static void a_recording_holds_as_many_dumps_as_a_run_asks(void)
{
	__u8 request[ATTACH_RECORDING_REQUEST_MAX + 1] = {};
	struct attach_recorder recorder = {};
	struct attach_recording rec;
	const __u8 *bytes;
	size_t len;
	__u32 i;

	for (i = 0; i < ATTACH_RECORDING_DUMPS_MAX; i++)
		attach_recorder_dump(&recorder, 0, 18, request,
				     ATTACH_RECORDING_REQUEST_MAX, one_answer,
				     sizeof(one_answer), 1);
	ASSERT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), 0);
	ASSERT_EQ(attach_recording_parse(bytes, len, &rec), 0);
	EXPECT_UEQ(rec.nr_dumps, ATTACH_RECORDING_DUMPS_MAX);
	EXPECT_UEQ(rec.dumps[ATTACH_RECORDING_DUMPS_MAX - 1].request_len,
		   ATTACH_RECORDING_REQUEST_MAX);

	attach_recorder_dump(&recorder, 0, 18, request, 0, NULL, 0, 0);
	EXPECT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), -E2BIG);
	attach_recorder_free(&recorder);

	attach_recorder_dump(&recorder, 0, 18, request, sizeof(request), NULL, 0, 0);
	EXPECT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), -E2BIG);
	attach_recorder_free(&recorder);
}

static void a_recording_takes_no_more_bytes_than_its_limit(void)
{
	struct attach_recorder recorder = {};
	size_t half = ATTACH_RECORDING_BYTES_MAX / 2;
	__u8 *answers = xcalloc(1, half);
	const __u8 *bytes;
	size_t len;

	ASSERT_TRUE(answers);
	put_le32(answers, (__u32)(half - sizeof(__le32)));
	attach_recorder_dump(&recorder, 0, 18, "", 0, answers, half, 1);
	EXPECT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), 0);
	attach_recorder_dump(&recorder, 0, 18, "", 0, answers, half, 1);
	EXPECT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), -E2BIG);
	/* A recorder that lost a dump stays no recording. */
	attach_recorder_dump(&recorder, 0, 18, "", 0, NULL, 0, 0);
	EXPECT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), -E2BIG);
	EXPECT_UEQ(recorder.dumps.count, 1);
	attach_recorder_free(&recorder);
	EXPECT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), 0);
	attach_recorder_free(&recorder);
	xfree(answers, half);
}

static const __u8 old_build[] = { 0xef, 0xc4, 0x81, 0x2f };
static const __u8 new_build[] = { 0x55, 0x4f, 0xc2, 0x85, 0xc9 };

#define LIBSSL		"/usr/lib/libssl.so.3"
#define LIBCRYPTO	"/usr/lib/libcrypto.so.3"

/* The build ID of one library read before a dump, and those of two more after it. */
static const __u8 *a_dump_among_build_ids(struct attach_recorder *rec, size_t *len)
{
	const __u8 *bytes = NULL;

	attach_recorder_build_id(rec, LIBSSL, strlen(LIBSSL), old_build, sizeof(old_build));
	attach_recorder_dump(rec, 0, 18, "ask", 3, one_answer, sizeof(one_answer), 1);
	attach_recorder_build_id(rec, LIBCRYPTO, strlen(LIBCRYPTO), NULL, 0);
	attach_recorder_build_id(rec, LIBSSL, strlen(LIBSSL), new_build, sizeof(new_build));
	ASSERT_EQ(attach_recorder_bytes(rec, &bytes, len), 0);
	return bytes;
}

static void build_ids_go_behind_the_dumps(void)
{
	struct attach_recorder recorder = {};
	struct attach_recording rec;
	const __u8 *bytes, *again;
	size_t len, len_again;

	bytes = a_dump_among_build_ids(&recorder, &len);
	ASSERT_EQ(attach_recording_parse(bytes, len, &rec), 0);
	ASSERT_UEQ(rec.nr_dumps, 1);
	ASSERT_UEQ(rec.nr_build_ids, 3);
	EXPECT_TRUE((const __u8 *)rec.build_ids[0].path > rec.dumps[0].answers);
	ASSERT_UEQ(rec.build_ids[0].path_len, strlen(LIBSSL));
	EXPECT_MEMEQ(rec.build_ids[0].path, LIBSSL, strlen(LIBSSL));
	ASSERT_UEQ(rec.build_ids[0].id_len, sizeof(old_build));
	EXPECT_MEMEQ(rec.build_ids[0].id, old_build, sizeof(old_build));
	ASSERT_UEQ(rec.build_ids[1].path_len, strlen(LIBCRYPTO));
	EXPECT_MEMEQ(rec.build_ids[1].path, LIBCRYPTO, strlen(LIBCRYPTO));
	EXPECT_UEQ(rec.build_ids[1].id_len, 0);
	ASSERT_UEQ(rec.build_ids[2].id_len, sizeof(new_build));
	EXPECT_MEMEQ(rec.build_ids[2].id, new_build, sizeof(new_build));
	EXPECT_TRUE(rec.build_ids[2].id + sizeof(new_build) == bytes + len);

	ASSERT_EQ(attach_recorder_bytes(&recorder, &again, &len_again), 0);
	EXPECT_UEQ(len_again, len);

	/* A dump recorded once the bytes were read still goes before the build IDs. */
	attach_recorder_dump(&recorder, 0, 22, "", 0, NULL, 0, 0);
	ASSERT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), 0);
	ASSERT_EQ(attach_recording_parse(bytes, len, &rec), 0);
	EXPECT_UEQ(rec.nr_dumps, 2);
	EXPECT_UEQ(rec.dumps[1].type, 22);
	ASSERT_UEQ(rec.nr_build_ids, 3);
	EXPECT_MEMEQ(rec.build_ids[2].id, new_build, sizeof(new_build));
	attach_recorder_free(&recorder);
	EXPECT_TRUE(!recorder.build_ids.bytes && !recorder.build_ids.len &&
		    !recorder.build_ids.count);
}

static void a_path_asked_again_gets_the_next_build_id_then_the_last(void)
{
	struct attach_recorder recorder = {};
	struct attach_recording rec;
	const __u8 *bytes;
	size_t len;

	bytes = a_dump_among_build_ids(&recorder, &len);
	ASSERT_EQ(attach_recording_parse(bytes, len, &rec), 0);
	EXPECT_TRUE(attach_recording_build_id(&rec, LIBSSL, strlen(LIBSSL)) ==
		    &rec.build_ids[0]);
	EXPECT_TRUE(attach_recording_build_id(&rec, LIBCRYPTO, strlen(LIBCRYPTO)) ==
		    &rec.build_ids[1]);
	EXPECT_TRUE(attach_recording_build_id(&rec, LIBSSL, strlen(LIBSSL)) ==
		    &rec.build_ids[2]);
	EXPECT_TRUE(attach_recording_build_id(&rec, LIBSSL, strlen(LIBSSL)) ==
		    &rec.build_ids[2]);
	EXPECT_TRUE(attach_recording_build_id(&rec, LIBCRYPTO, strlen(LIBCRYPTO)) ==
		    &rec.build_ids[1]);

	EXPECT_TRUE(!attach_recording_build_id(&rec, LIBSSL, strlen(LIBSSL) - 1));
	EXPECT_TRUE(!attach_recording_build_id(&rec, "/usr/lib/libssl.so.1", strlen(LIBSSL)));
	EXPECT_TRUE(!attach_recording_build_id(&rec, LIBSSL ".5", strlen(LIBSSL) + 2));
	/* The dump is answered whatever the build IDs were asked. */
	EXPECT_TRUE(attach_recording_answer(&rec, 0, 18, "ask", 3) == &rec.dumps[0]);
	attach_recorder_free(&recorder);
}

/* A recording of one build ID of four bytes for a path, with one __le32 at off changed. */
static int parse_changed_build_id(const char *path, size_t path_len, size_t off, __u32 value)
{
	struct attach_recorder recorder = {};
	struct attach_recording rec;
	const __u8 *bytes;
	__u8 *copy;
	size_t len;
	int ret;

	attach_recorder_build_id(&recorder, path, path_len, old_build, sizeof(old_build));
	ASSERT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), 0);
	copy = xmalloc(len);
	if (!copy)
		abort();
	memcpy(copy, bytes, len);
	put_le32(copy + off, value);
	ret = attach_recording_parse(copy, len, &rec);
	xfree(copy, len);
	attach_recorder_free(&recorder);
	return ret;
}

static void a_build_id_that_does_not_fit_its_record_is_refused(void)
{
	/* The header, then the record: its kind and length, and its build ID. */
	enum { VERSION = 4, KIND = 12, LEN = 16, PATH_LEN = 20, ID_LEN = 24, PATH = 28 };
	struct attach_recorder recorder = {};
	struct attach_recording rec;
	const __u8 *bytes;
	size_t len, cut;

	EXPECT_EQ(parse_changed_build_id("/lib", 4, VERSION, 1), 0);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, KIND, 1), -EBADMSG);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, LEN, 15), -EBADMSG);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, LEN, 17), -EBADMSG);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, LEN, 7), -EBADMSG);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, PATH_LEN, 0), -EBADMSG);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, PATH_LEN, 3), -EBADMSG);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, PATH_LEN, 5), -EBADMSG);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, PATH_LEN, 0xffffffff), -EBADMSG);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, ID_LEN, 3), -EBADMSG);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, ID_LEN, 5), -EBADMSG);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, ID_LEN, 65), -EBADMSG);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, ID_LEN, 0xffffffff), -EBADMSG);
	/* A path that is not absolute, and one that holds a NUL. */
	EXPECT_EQ(parse_changed_build_id("/lib", 4, PATH, 0x62696c2e), -EBADMSG);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, PATH, 0x6200692f), -EBADMSG);
	EXPECT_EQ(parse_changed_build_id("/lib", 4, PATH, 0x3462692f), 0);

	bytes = a_dump_among_build_ids(&recorder, &len);
	for (cut = 0; cut < len; cut++)
		UNIT_CHECK(0, attach_recording_parse(bytes, cut, &rec) == -EBADMSG,
			   "%zu of %zu bytes are a recording", cut, len);
	attach_recorder_free(&recorder);
}

/* What a writer puts behind the dumps, a reader refuses before one. */
static void a_dump_behind_a_build_id_is_refused(void)
{
	enum { NR_RECORDS = 8, BUILD_ID_END = 29 };
	__u8 build_id_first[] = {
		'A', 'T', 'R', 'C', 1, 0, 0, 0, 2, 0, 0, 0,
		2, 0, 0, 0, 9, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, '/',
		1, 0, 0, 0, 16, 0, 0, 0,
		0, 0, 0, 0, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	};
	struct attach_recording rec;

	EXPECT_EQ(attach_recording_parse(build_id_first, sizeof(build_id_first), &rec),
		  -EBADMSG);
	EXPECT_UEQ(rec.nr_build_ids, 0);
	/* Each of the two records is one a recording takes. */
	put_le32(build_id_first + NR_RECORDS, 1);
	EXPECT_EQ(attach_recording_parse(build_id_first, BUILD_ID_END, &rec), 0);
	EXPECT_UEQ(rec.nr_build_ids, 1);
	memmove(build_id_first + sizeof(struct attach_recording_header),
		build_id_first + BUILD_ID_END, sizeof(build_id_first) - BUILD_ID_END);
	EXPECT_EQ(attach_recording_parse(build_id_first,
					 sizeof(build_id_first) - BUILD_ID_END +
					 sizeof(struct attach_recording_header), &rec), 0);
	EXPECT_UEQ(rec.nr_dumps, 1);
}

static void a_recording_holds_as_many_build_ids_as_a_run_asks(void)
{
	char path[ATTACH_RECORDING_PATH_MAX + 1];
	__u8 id[ATTACH_RECORDING_BUILD_ID_MAX + 1] = {};
	struct attach_recorder recorder = {};
	struct attach_recording rec;
	const __u8 *bytes;
	size_t len;
	__u32 i;

	memset(path, 'a', sizeof(path));
	path[0] = '/';
	for (i = 0; i < ATTACH_RECORDING_BUILD_IDS_MAX; i++)
		attach_recorder_build_id(&recorder, path, ATTACH_RECORDING_PATH_MAX, id,
					 ATTACH_RECORDING_BUILD_ID_MAX);
	ASSERT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), 0);
	ASSERT_EQ(attach_recording_parse(bytes, len, &rec), 0);
	EXPECT_UEQ(rec.nr_build_ids, ATTACH_RECORDING_BUILD_IDS_MAX);
	EXPECT_UEQ(rec.build_ids[ATTACH_RECORDING_BUILD_IDS_MAX - 1].path_len,
		   ATTACH_RECORDING_PATH_MAX);

	attach_recorder_build_id(&recorder, "/lib", 4, NULL, 0);
	EXPECT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), -E2BIG);
	attach_recorder_free(&recorder);

	attach_recorder_build_id(&recorder, "/lib", 4, id, sizeof(id));
	EXPECT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), -E2BIG);
	attach_recorder_free(&recorder);
}

static void a_recorder_takes_an_absolute_path_alone(void)
{
	char path[ATTACH_RECORDING_PATH_MAX + 1];
	struct attach_recorder recorder = {};
	const __u8 *bytes;
	size_t len;

	attach_recorder_build_id(&recorder, "lib", 3, NULL, 0);
	EXPECT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), -EINVAL);
	attach_recorder_free(&recorder);

	attach_recorder_build_id(&recorder, "", 0, NULL, 0);
	EXPECT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), -EINVAL);
	attach_recorder_free(&recorder);

	attach_recorder_build_id(&recorder, "/li\0b", 6, NULL, 0);
	EXPECT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), -EINVAL);
	attach_recorder_free(&recorder);

	memset(path, 'a', sizeof(path));
	path[0] = '/';
	attach_recorder_build_id(&recorder, path, sizeof(path), NULL, 0);
	EXPECT_EQ(attach_recorder_bytes(&recorder, &bytes, &len), -EINVAL);
	attach_recorder_free(&recorder);
}

static const struct unit_case cases[] = {
	UNIT_CASE(what_a_recorder_writes_reads_back),
	UNIT_CASE(a_recording_without_a_dump_is_its_header),
	UNIT_CASE(a_request_asked_again_gets_the_next_dump_then_the_last),
	UNIT_CASE(bytes_that_are_no_recording_are_refused),
	UNIT_CASE(a_recording_holds_as_many_dumps_as_a_run_asks),
	UNIT_CASE(a_recording_takes_no_more_bytes_than_its_limit),
	UNIT_CASE(build_ids_go_behind_the_dumps),
	UNIT_CASE(a_path_asked_again_gets_the_next_build_id_then_the_last),
	UNIT_CASE(a_build_id_that_does_not_fit_its_record_is_refused),
	UNIT_CASE(a_dump_behind_a_build_id_is_refused),
	UNIT_CASE(a_recording_holds_as_many_build_ids_as_a_run_asks),
	UNIT_CASE(a_recorder_takes_an_absolute_path_alone),
	{}
};

UNIT_SUITE(attach_recording, cases);

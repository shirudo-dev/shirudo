/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The recording of what an attach script read of a node, the answers of
 * its netlink dumps and the build IDs of the files it asked about, which
 * a run of a script somewhere else reads in the node's stead.
 */

#ifndef SHIRUDO_ATTACH_RECORDING_H
#define SHIRUDO_ATTACH_RECORDING_H

#include <stddef.h>

#include <shirudo/compiler.h>
#include <shirudo/types.h>

#define ATTACH_RECORDING_MAGIC		0x43525441u	/* "ATRC" le */
#define ATTACH_RECORDING_VERSION	1u
#define ATTACH_RECORDING_BYTES_MAX	(32u << 20)
/* As many dumps as one run of a script may ask for. */
#define ATTACH_RECORDING_DUMPS_MAX	16u
/* The bytes a script may send behind the netlink header of a request. */
#define ATTACH_RECORDING_REQUEST_MAX	512u
/* As many files as one run of a script may ask the build ID of. */
#define ATTACH_RECORDING_BUILD_IDS_MAX	16u
/* PATH_MAX without its terminator. */
#define ATTACH_RECORDING_PATH_MAX	4095u
/* UPATCH_BUILD_ID_MAX, the longest GNU build ID shirudo takes. */
#define ATTACH_RECORDING_BUILD_ID_MAX	64u

enum attach_record_kind {
	ATTACH_RECORD_DUMP = 1,
	ATTACH_RECORD_BUILD_ID = 2,
};

/*
 * The file: this, then nr_records records, the dumps before the build
 * IDs, and nothing after the last.
 */
struct attach_recording_header {
	__le32	magic;
	__le32	version;
	__le32	nr_records;
};

/* A record: this, then len bytes of the kind. */
struct attach_record_header {
	__le32	kind;
	__le32	len;
};

/*
 * The bytes of a dump: this, the request_len bytes the script sent, then
 * nr_answers answers, each a __le32 length and that many bytes, which
 * end where the record does.
 */
struct attach_record_dump {
	__le32	protocol;
	__le32	type;
	__le32	request_len;
	__le32	nr_answers;
};

/*
 * The bytes of a build ID: this, the path_len bytes of the absolute path
 * the script named, then the id_len bytes of the GNU build ID of the file
 * there, none for a path without a regular file that has one.
 */
struct attach_record_build_id {
	__le32	path_len;
	__le32	id_len;
};

struct attach_recorded_dump {
	__u32		protocol;
	__u32		type;
	const __u8	*request;
	__u32		request_len;
	/* Each answer behind its length, a __le32. */
	const __u8	*answers;
	size_t		answers_len;
	__u32		nr_answers;
};

struct attach_recorded_build_id {
	/* Not terminated, and without a NUL. */
	const char	*path;
	__u32		path_len;
	const __u8	*id;
	__u32		id_len;
};

struct attach_recording {
	struct attach_recorded_dump	dumps[ATTACH_RECORDING_DUMPS_MAX];
	__u32				nr_dumps;
	/* How many of a request's dumps a run has been given, by the first of them. */
	__u32				given[ATTACH_RECORDING_DUMPS_MAX];
	struct attach_recorded_build_id	build_ids[ATTACH_RECORDING_BUILD_IDS_MAX];
	__u32				nr_build_ids;
	/* The same for the build IDs of a path. */
	__u32				ids_given[ATTACH_RECORDING_BUILD_IDS_MAX];
};

/*
 * The dumps and build IDs of the recording in the len bytes at bytes,
 * which they point into. -EBADMSG for bytes that are no recording of
 * this version: a record that does not fit, of another kind or with
 * bytes left over, an answer that ends past its record, a request longer
 * than a script may send, a path that is not absolute, holds a NUL or is
 * longer than a path can be, a build ID longer than shirudo takes, a dump
 * behind a build ID, more dumps or build IDs than a run may ask for, or
 * bytes after the last record.
 */
int attach_recording_parse(const __u8 *bytes, size_t len,
			   struct attach_recording *rec) __must_check;

/*
 * The recorded dump that answers the request: the first one of that
 * request the first time a run asks, the next one the next time, and the
 * last one from then on. NULL when the recording holds none.
 */
const struct attach_recorded_dump *
attach_recording_answer(struct attach_recording *rec, __u32 protocol,
			__u32 type, const void *request, size_t request_len);

/*
 * The recorded build ID of the path: the first one recorded for it the
 * first time a run asks, the next one the next time, and the last one
 * from then on. NULL when the recording holds none.
 */
const struct attach_recorded_build_id *
attach_recording_build_id(struct attach_recording *rec, const char *path,
			  size_t path_len);

/* Records of one kind as they grow. */
struct attach_records {
	__u8	*bytes;
	size_t	len;
	size_t	cap;
	__u32	count;
};

/* A recording as it grows, record by record. Zero it to start one. */
struct attach_recorder {
	/* The header and the dumps. */
	struct attach_records	dumps;
	/* What a recording holds behind its dumps. */
	struct attach_records	build_ids;
	/* The first record it could not take, which leaves it no recording. */
	int			err;
};

/*
 * Adds a dump with its answers, each behind its length, a __le32. One
 * dump or more bytes than a recording holds, or no memory for them, is
 * what attach_recorder_bytes() then returns.
 */
void attach_recorder_dump(struct attach_recorder *rec, __u32 protocol,
			  __u32 type, const void *request, size_t request_len,
			  const __u8 *answers, size_t answers_len,
			  __u32 nr_answers);

/*
 * Adds the build ID a script was given for the absolute path, of id_len 0
 * for a path without a regular file that has one. A recording takes as
 * many as a run may ask for, and what does not fit, or a path a recording
 * cannot hold, is what attach_recorder_bytes() then returns.
 */
void attach_recorder_build_id(struct attach_recorder *rec, const char *path,
			      size_t path_len, const __u8 *id, __u32 id_len);

/*
 * The recording as a file holds it, in bytes that stay the recorder's.
 * -E2BIG when a record did not fit, -EINVAL for a path that is not
 * absolute or holds a NUL, or -ENOMEM.
 */
int attach_recorder_bytes(struct attach_recorder *rec, const __u8 **bytes,
			  size_t *len) __must_check;
void attach_recorder_free(struct attach_recorder *rec);

#endif /* SHIRUDO_ATTACH_RECORDING_H */

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The jobs a target keeps: the sealed archives of the loaded job
 * upatches.
 */

#include <errno.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "job.h"
#include "paths.h"
#include "seal.h"
#include "upatch.h"

static bool job_load(const struct upatch *u)
{
	return u->hdr.type == UPATCH_TYPE_JOB && !upatch_is_unload(u);
}

/* The sealed archive of name, opened: 0, or -ENOENT for none. */
static int archive_open(const char *name, struct upatch *u)
{
	char path[PATH_MAX];
	int fd, ret;

	if (strsprintf(path, sizeof(path), "%s/%s.upatch", UPATCHES_DIR,
		       name) < 0)
		return -ENAMETOOLONG;
	fd = seal_open_read(path);
	if (fd < 0)
		return fd;
	ret = upatch_open_fd(fd, u);
	close(fd);
	return ret;
}

/*
 * 1 with *u open when the archive of name is a job load; 0 when there is
 * none, or one that is foreign, malformed or of another kind, which boot
 * restore ignores too; -errno when that cannot be told.
 */
int job_archive_open(const char *name, struct upatch *u)
{
	int ret = archive_open(name, u);

	if (ret == -ENOENT || ret == -EPERM || ret == -EINVAL ||
	    ret == -EFBIG)
		return 0;
	if (ret)
		return ret;
	if (job_load(u))
		return 1;
	upatch_close(u);
	return 0;
}

int job_payload(const char *name, __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	struct upatch_job job;
	struct upatch u;
	int ret;

	ret = job_archive_open(name, &u);
	if (ret <= 0)
		return ret ? ret : -ENOENT;
	/* The seal vouches for the archive; job run verifies before it runs. */
	if (!upatch_signed_job(&u, &job)) {
		upatch_close(&u);
		return -ENOENT;
	}
	memcpy(payload, u.hdr.payload_sha256, UPATCH_PAYLOAD_HASH_LEN);
	upatch_close(&u);
	return 0;
}

bool job_loaded(const char *name)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];

	return !job_payload(name, payload);
}

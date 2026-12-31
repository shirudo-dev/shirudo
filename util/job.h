/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The jobs a target keeps: each loaded job upatch is its sealed archive,
 * which holds the signed spec and the LuaJIT script.
 */

#ifndef SHIRUDO_UTIL_JOB_H
#define SHIRUDO_UTIL_JOB_H

#include <stdbool.h>

#include <shirudo/misc.h>
#include <shirudo/upatch.h>

struct upatch;
struct upatch_job;

/*
 * 1 with *u open when the archive of name is a job load; 0 when there is
 * none, or one that is foreign, malformed or of another kind, which boot
 * restore ignores too; -errno when that cannot be told. The caller
 * verifies the signature before it acts on the script.
 */
int job_archive_open(const char *name, struct upatch *u);

/*
 * The payload digest of the job upatch loaded under name: its sealed
 * archive is a job load with a signed spec. -ENOENT without such an
 * archive, as when it is foreign, malformed or another kind of upatch,
 * or another negative errno when that cannot be told.
 */
int job_payload(const char *name,
		__u8 payload[UPATCH_PAYLOAD_HASH_LEN]) __must_check;

/* Whether job_payload() finds name loaded. A check that cannot run counts as not loaded. */
bool job_loaded(const char *name);

#endif /* SHIRUDO_UTIL_JOB_H */

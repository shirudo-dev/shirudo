/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Whether the files a loaded upatch labels or probes still carry its
 * label or its probes.
 */

#ifndef SHIRUDO_UTIL_UPATCH_FILES_H
#define SHIRUDO_UTIL_UPATCH_FILES_H

#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/types.h>

struct prog_spec;

/* The file the probes of a program are in, as stat() names it. */
struct upatch_probed {
	__u64	dev;
	__u64	ino;
};

/*
 * What a load recorded on the pin directory of name: the file of each
 * program with a uprobe target, in program order. The number of them
 * in out, which holds max, 0 where the load recorded none, -EINVAL for
 * a value that is no such list, or the -errno of the read.
 */
int upatch_pin_probed(const char *name, struct upatch_probed *out,
		      size_t max) __must_check;

/* What a loaded upatch probes and labels, from its verified archive. */
struct upatch_files {
	const struct prog_spec		*specs;
	__u32				nr_progs;
	/* As upatch_pin_probed() reads them. */
	const struct upatch_probed	*probed;
	size_t				nr_probed;
	/* As upatch_signed_policy_labels() gives them, or NULL. */
	const void			*labels;
	__u32				labels_len;
};

/* A non-zero return ends the walk, which returns it. */
typedef int (*upatch_file_cb)(const char *path, const char *why, void *ctx);

/*
 * Calls cb for each file that runs without the upatch, once a path, with
 * why: one a uprobe program names that is not the inode probed or no
 * longer the build the program was made for, and one a label names, or
 * a regular file a label's pattern matches, without the bit of its
 * entry. A path that names no file is none: nothing runs from it.
 * Both walks run, and the first to fail gives the result: -ENODATA when
 * probed holds fewer files than specs has uprobe programs, -EINVAL for
 * labels that do not parse, or the -errno of a path that cannot be
 * looked at.
 */
int upatch_files_each_uncovered(const struct upatch_files *files,
				upatch_file_cb cb, void *ctx) __must_check;

#endif /* SHIRUDO_UTIL_UPATCH_FILES_H */

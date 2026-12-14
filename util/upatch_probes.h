/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The links of a plan that go into files: the files their paths name, the
 * pins that hold them, and what the two say of each link.
 */

#ifndef SHIRUDO_UTIL_UPATCH_PROBES_H
#define SHIRUDO_UTIL_UPATCH_PROBES_H

#include <stdbool.h>

#include <shirudo/types.h>
#include <shirudo/upatch.h>

#include "attach.h"
#include "upatch_pins.h"
#include "upatch_verify.h"

struct prog_spec;

/* What keeps a link out of a file of the build it names, beside a negative errno. */
enum probe_attach_err {
	/* The offset is outside the file, or the bytes there are not the expected ones. */
	PROBE_ERR_SITE = 64,
	/* The kernel takes no probe at the offset. */
	PROBE_ERR_REFUSED,
	/* The file is on overlayfs, where a copy-up takes it out of its probes. */
	PROBE_ERR_OVERLAY,
};

/* Of an enum probe_attach_err or a negative errno. */
const char *probe_attach_strerror(int err);
/* The negative errno a report carries for err. */
int probe_attach_errno(int err);

/*
 * What names a link into a file among the links of its upatch, from all
 * that makes it the one it is: the first bytes of SHA256(tag || NUL ||
 * program || offset || cookie || length of the build ID || build ID ||
 * file), tag "shirudo-uprobe-link", the numbers most significant byte
 * first, in 4, 4 and 8 bytes, and the length in one. 0 or a negative
 * errno.
 */
int upatch_probe_id(const struct attach_probe *probe, __u8 id[UPATCH_PROBE_ID_LEN]);

/* The file a path names, opened once for all the links that name it. */
struct probe_file {
	/* Of the plan. */
	const char	*path;
	/* Open on the regular file, or the negative errno of elf_target_open(). */
	int		fd;
	__u64		dev;
	__u64		ino;
	__u64		size;
	/* 0 for a file without a GNU build ID the reader takes. */
	__u32		build_id_len;
	__u8		build_id[UPATCH_BUILD_ID_MAX];
	/* -EACCES or -EPERM when the file cannot be read for its build ID. */
	int		read_err;
	/* As on_overlayfs() has it: the file takes no link. */
	bool		overlay;
};

/* A pinned link into a file: what its pin names and what the kernel reports. */
struct probe_pinned {
	struct upatch_probe_pin	named;
	/* An index into the programs; UINT32_MAX for a link that is no uprobe of one. */
	__u32			program;
	__u32			offset;
	__u64			cookie;
	bool			retprobe;
};

struct probe_pins {
	struct probe_pinned	*links;
	__u32			nr;
};

/* What the file and the pins say of one link of a plan. */
struct probe_status {
	__u8				id[UPATCH_PROBE_ID_LEN];
	const struct probe_file		*file;
	/*
	 * 0 when the file is of the build the link names, -ENOENT or -ENOTDIR
	 * without a file, -ESTALE for another build or what is no regular
	 * file, or the negative errno that kept the file from being read.
	 */
	int				file_err;
	/*
	 * Attached: a pin holds the link in the file the path names, or in
	 * an earlier one while the path names no file of the build. With
	 * to_attach, the file is of the build and holds no link: pending,
	 * or refused where the file is on overlayfs or probe_site_fits()
	 * says so, skipped for a link a refusal leaves out; a pass tries
	 * each again. Without to_attach, no pass changes it: skipped, of a
	 * link a refusal leaves out whose path names no file of the build,
	 * and pending otherwise.
	 */
	enum upatch_link_state		state;
	bool				to_attach;
	/* NULL for an attached link. */
	const char			*reason;
};

/*
 * Whether the file takes the link by what it holds: 0, PROBE_ERR_SITE for
 * an offset outside the file or other bytes there than the link expects,
 * or the negative errno of the read.
 */
int probe_site_fits(const struct attach_probe *probe, const struct probe_file *file);

struct upatch_probes {
	struct probe_file	*files;
	__u32			nr_files;
	struct probe_pins	pins;
	/* For each pin, whether the plan names its link. */
	bool			*planned;
	/* For each link into a file of the plan, in the plan's order. */
	struct probe_status	*status;
	__u32			nr_status;
};

/*
 * The pins of the links into files of name, by id, device and inode, each
 * with the program of specs its link runs: 0, or a negative errno, -ENOENT
 * and -ESTALE for a program pin that is missing or holds another type of
 * program among them. probe_pins_free() releases them either way.
 */
int upatch_probe_pins(const char *name, const struct prog_spec *specs,
		      __u32 nr_progs, struct probe_pins *pins);
void probe_pins_free(struct probe_pins *pins);

/*
 * Compares the links into files of the plan with the pins, which it takes
 * over, and with the files their paths name now in root_fd, -1 for the
 * caller's root, which stay open until upatch_probes_free(): 0 or a
 * negative errno. A link is its pin's when the pin names its id and the
 * kernel reports its program, offset and cookie, as a uretprobe for a
 * program of that kind.
 */
int upatch_probes_compare(int root_fd, const struct attach_plan *plan,
			  const struct prog_spec *specs,
			  struct probe_pins *pins, struct upatch_probes *out);

/* upatch_probe_pins(), then upatch_probes_compare() in the caller's root. */
int upatch_probes_read(const char *name, const struct prog_spec *specs,
		       __u32 nr_progs, const struct attach_plan *plan,
		       struct upatch_probes *out);
void upatch_probes_free(struct upatch_probes *probes);

/* Whether a pass has nothing to do: no link to attach and no pin to remove. */
bool upatch_probes_applied(const struct upatch_probes *probes);

#endif /* SHIRUDO_UTIL_UPATCH_PROBES_H */

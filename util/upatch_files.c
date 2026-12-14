// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Whether the files a loaded upatch labels or probes still carry its
 * label or its probes, and the mark boot restore leaves for a upatch
 * whose file it did not find as built.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <shirudo/overflow.h>
#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "attach.h"
#include "elf_target.h"
#include "paths.h"
#include "seal.h"
#include "upatch.h"
#include "upatch_files.h"
#include "upatch_probes.h"

int upatch_pin_probed(const char *name, struct upatch_probed *out, size_t max)
{
	char dir[PATH_MAX];
	ssize_t n;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	n = getxattr(dir, XATTR_PROBED, out, size_mul(max, sizeof(*out)));
	if (n < 0)
		return errno == ENODATA ? 0 : -errno;
	if ((size_t)n % sizeof(*out))
		return -EINVAL;
	return (int)((size_t)n / sizeof(*out));
}

/*
 * 1 when the file at the path of spec is the build spec was made for, 0
 * when it is another, no regular file or no build ID can be read from
 * it, or the -errno of its open. Read, never mapped: elf_build_id_fd()
 * says why.
 */
static int build_matches(const struct prog_spec *spec)
{
	struct stat st;
	bool matches;
	int fd;

	fd = elf_target_open(-1, spec->uprobe_path, &st);
	if (fd == -ESTALE)
		return 0;
	if (fd < 0)
		return fd;
	matches = !elf_build_id_verify_fd(fd, spec->build_id,
					  spec->build_id_len);
	close(fd);
	return matches;
}

static bool path_of_earlier_spec(const struct prog_spec *specs, __u32 i)
{
	__u32 j;

	for (j = 0; j < i; j++) {
		if (kind_has_uprobe_target(specs[j].kind) &&
		    !strcmp(specs[j].uprobe_path, specs[i].uprobe_path))
			return true;
	}
	return false;
}

static bool no_file(int err)
{
	return err == -ENOENT || err == -ENOTDIR;
}

/*
 * A path that names something the walk cannot look at is reported like a
 * file without its probes, and the walk goes on. Ending the walk there
 * would let root hide a replaced file behind a link to itself at a path
 * that is checked before it.
 */
#define UNREAD	"cannot be read"

/*
 * Why the file at the path of spec is one to report, or NULL. The probes
 * are in the inode the load found, at the offsets of its build: another
 * inode at the path has none, and other bytes in that inode have them
 * where that build had its functions.
 */
static const char *probed_changed(const struct prog_spec *spec,
				  const struct upatch_probed *file)
{
	int same_build = 0;
	struct stat st;

	if (stat(spec->uprobe_path, &st))
		return no_file(-errno) ? NULL : UNREAD;
	if (S_ISREG(st.st_mode))
		same_build = build_matches(spec);
	if (same_build < 0)
		return no_file(same_build) ? NULL : UNREAD;
	if (st.st_dev != file->dev || st.st_ino != file->ino)
		return same_build ? "replaced by a copy of the same build" :
				    "replaced by another build";
	return same_build ? NULL : "rewritten in place";
}

static int each_probed_changed(const struct upatch_files *files,
			       upatch_file_cb cb, void *ctx)
{
	const struct prog_spec *specs = files->specs;
	size_t nr_seen = 0;
	const char *why;
	__u32 i;
	int ret;

	for (i = 0; i < files->nr_progs; i++) {
		if (!kind_has_uprobe_target(specs[i].kind))
			continue;
		if (nr_seen == files->nr_probed)
			return -ENODATA;
		why = path_of_earlier_spec(specs, i) ? NULL :
		      probed_changed(&specs[i], &files->probed[nr_seen]);
		nr_seen++;
		ret = why ? cb(specs[i].uprobe_path, why, ctx) : 0;
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * Whether each_probed_changed() reports path: the inode that took the
 * place of a probed one has no label either, and one line says so.
 */
static bool reported_as_probed(const struct upatch_files *files,
			       const char *path)
{
	const struct prog_spec *specs = files->specs;
	size_t nr_seen = 0;
	__u32 i;

	for (i = 0; i < files->nr_progs && nr_seen < files->nr_probed; i++) {
		if (!kind_has_uprobe_target(specs[i].kind))
			continue;
		if (!strcmp(specs[i].uprobe_path, path))
			return probed_changed(&specs[i], &files->probed[nr_seen]);
		nr_seen++;
	}
	return false;
}

/* Whether a link of the build the file holds puts the program into it. */
static bool build_has_program(const struct upatch_files *files,
			      const struct probe_file *file, __u32 program)
{
	const struct upatch_probes *probes = files->probes;
	__u32 i;

	for (i = 0; i < probes->nr_status; i++) {
		if (probes->status[i].file == file && !probes->status[i].file_err &&
		    files->plan->probes[i].program == program)
			return true;
	}
	return false;
}

/*
 * Why the file is one to report, as probed_changed() says it, or NULL.
 * The file a link of the plan names
 * runs with the upatch when it holds each link the plan has for its
 * build, and the plan has one for it from each program that it puts at
 * the path: whether a link asks to be left out decides what a load and a
 * pass do, not what the file runs without.
 */
static const char *planned_uncovered(const struct upatch_files *files,
				     const struct probe_file *file)
{
	const struct upatch_probes *probes = files->probes;
	const char *why = NULL;
	__u32 i;

	/* Nothing maps what is no regular file. */
	if (file->fd < 0)
		return no_file(file->fd) || file->fd == -ESTALE ? NULL : UNREAD;
	if (file->read_err)
		return UNREAD;
	for (i = 0; i < probes->nr_status; i++) {
		const struct probe_status *st = &probes->status[i];

		if (st->file != file)
			continue;
		if (st->file_err) {
			if (!build_has_program(files, file, files->plan->probes[i].program))
				why = "a build its plan does not cover";
		} else if (st->state != UPATCH_LINK_ATTACHED && !why) {
			why = st->state == UPATCH_LINK_PENDING ?
			      "a link of its plan is not attached" :
			      "refuses a link of its plan";
		}
	}
	return why;
}

static int each_planned_uncovered(const struct upatch_files *files,
				  upatch_file_cb cb, void *ctx)
{
	const struct upatch_probes *probes = files->probes;
	const char *why;
	__u32 i;
	int ret;

	if (!probes)
		return 0;
	for (i = 0; i < probes->nr_files; i++) {
		const struct probe_file *file = &probes->files[i];

		why = reported_as_probed(files, file->path) ? NULL :
		      planned_uncovered(files, file);
		ret = why ? cb(file->path, why, ctx) : 0;
		if (ret)
			return ret;
	}
	return 0;
}

/* Whether each_planned_uncovered() reports path. */
static bool reported_as_planned(const struct upatch_files *files, const char *path)
{
	const struct upatch_probes *probes = files->probes;
	__u32 i;

	for (i = 0; probes && i < probes->nr_files; i++) {
		if (!strcmp(probes->files[i].path, path))
			return planned_uncovered(files, &probes->files[i]);
	}
	return false;
}

struct label_walk {
	const struct upatch_files	*files;
	upatch_file_cb			cb;
	void				*ctx;
};

/*
 * 1 when the file at path lacks one of bits, 0 when it has them or is not
 * there, -errno when its label cannot be read.
 */
static int label_missing(const char *path, __u64 bits, bool follow)
{
	__u64 label = 0;
	ssize_t n;

	n = follow ? getxattr(path, XATTR_POLICY, &label, sizeof(label)) :
		     lgetxattr(path, XATTR_POLICY, &label, sizeof(label));
	if (n < 0 && no_file(-errno))
		return 0;
	if (n < 0 && errno != ENODATA && errno != EOPNOTSUPP)
		return -errno;
	return n != (ssize_t)sizeof(label) || (label & bits) != bits;
}

/*
 * 1 when the label is for the file at path: every file, or the files of
 * the build it names. 0 when it is not or no file is there, -errno when
 * the file cannot be opened.
 */
static int label_names(const struct policy_label *label, const char *path, bool follow)
{
	int fd, named;

	if (!label->names)
		return 1;
	/* A FIFO root puts at the path would hold status without O_NONBLOCK. */
	fd = open(path, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | (follow ? 0 : O_NOFOLLOW));
	if (fd < 0)
		return no_file(-errno) ? 0 : -errno;
	named = label->names(fd, label->arg);
	close(fd);
	return named;
}

static int label_one(const struct label_walk *w, const struct policy_label *label,
		     const char *path, bool follow)
{
	int ret = label_names(label, path, follow);

	if (ret == 1)
		ret = label_missing(path, label->bits, follow);
	if (!ret || reported_as_probed(w->files, path) ||
	    reported_as_planned(w->files, path))
		return 0;
	return w->cb(path, ret < 0 ? UNREAD : "no policy label", w->ctx);
}

/* As a load labels them: the regular files of the directory itself. */
static int label_matches(const struct label_walk *w, DIR *dir,
			 const char *dir_path, const struct policy_label *label)
{
	char path[PATH_MAX];
	struct dirent *de;
	struct stat st;
	int dfd, ret;

	dfd = dirfd(dir);
	if (dfd < 0)
		return -errno;
	for (;;) {
		errno = 0;
		de = readdir(dir);
		if (!de)
			return errno ? -errno : 0;
		if (!name_glob_match(label->pattern, de->d_name, strlen(de->d_name)) ||
		    fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) ||
		    !S_ISREG(st.st_mode))
			continue;
		if (strsprintf(path, sizeof(path), "%s%s", dir_path,
			       de->d_name) < 0)
			return -ENAMETOOLONG;
		ret = label_one(w, label, path, false);
		if (ret)
			return ret;
	}
}

static int label_pattern(const struct label_walk *w,
			 const struct policy_label *label)
{
	char dir_path[PATH_MAX];
	DIR *dir;
	int ret;

	/* The directory with its '/', which a pattern in the root keeps. */
	if (span_to_str(dir_path, sizeof(dir_path), label->path,
			label->pattern - label->path) < 0)
		return -ENAMETOOLONG;
	dir = opendir(dir_path);
	if (!dir)
		return no_file(-errno) ? 0 : w->cb(dir_path, UNREAD, w->ctx);
	ret = label_matches(w, dir, dir_path, label);
	closedir(dir);
	return ret;
}

static int each_label_missing(const struct label_walk *w)
{
	const struct attach_plan *plan = w->files->plan;
	struct policy_label label;
	__u32 i, next;
	int ret;

	if (!plan)
		return 0;
	for (i = 0; i < plan->nr_labels; i = next) {
		next = attach_plan_label(plan, i, &label);
		if (label.pattern)
			ret = label_pattern(w, &label);
		else
			ret = label_one(w, &label, label.path, true);
		if (ret)
			return ret;
	}
	return 0;
}

int upatch_files_each_uncovered(const struct upatch_files *files,
				upatch_file_cb cb, void *ctx)
{
	struct label_walk w = { .files = files, .cb = cb, .ctx = ctx };
	int probed, planned, labels;

	probed = each_probed_changed(files, cb, ctx);
	if (probed > 0)
		return probed;
	planned = each_planned_uncovered(files, cb, ctx);
	if (planned > 0)
		return planned;
	labels = each_label_missing(&w);
	if (labels > 0)
		return labels;
	if (probed)
		return probed;
	return planned ? planned : labels;
}

#define WHY_MAX	64

static int unrestored_dir(char *out, size_t cap, const char *name)
{
	char bpffs_name[UPATCH_BPFFS_NAME_MAX + 1];

	if (upatch_bpffs_name(bpffs_name, sizeof(bpffs_name), name))
		return -ENAMETOOLONG;
	return path_join(out, cap, BPFFS_UNRESTORED_DIR, bpffs_name);
}

/* The reason is the mark, so it goes on last. */
int upatch_unrestored_note(const char *name, const char *path,
			   const char *why)
{
	char dir[PATH_MAX];
	int ret;

	ret = unrestored_dir(dir, sizeof(dir), name);
	if (ret)
		return ret;
	if (mkdir(BPFFS_UNRESTORED_DIR, 0700) && errno != EEXIST)
		return -errno;
	if (mkdir(dir, 0700) && errno != EEXIST)
		return -errno;
	if (setxattr(dir, XATTR_UNRESTORED_TARGET, path, strlen(path), 0) ||
	    setxattr(dir, XATTR_UNRESTORED_WHY, why, strlen(why), 0))
		return -errno;
	return 0;
}

/*
 * The directory stays: the bpffs guards let one go only with the pins
 * of a upatch, under a grant for its pin directory.
 */
int upatch_unrestored_clear(const char *name)
{
	char dir[PATH_MAX];
	int ret;

	ret = unrestored_dir(dir, sizeof(dir), name);
	if (ret)
		return ret;
	if (removexattr(dir, XATTR_UNRESTORED_WHY) && errno != ENODATA &&
	    errno != ENOENT)
		return -errno;
	return 0;
}

/* The value of xattr on dir, a string of at most cap - 1 bytes. */
static int mark_text(const char *dir, const char *xattr, char *out,
		     size_t cap)
{
	ssize_t n = getxattr(dir, xattr, out, cap - 1);

	if (n < 0)
		return -errno;
	return span_to_str(out, cap, out, (size_t)n);
}

static int unrestored_one(const char *entry,
			  int (*cb)(const char *name, const char *path,
				    const char *why, void *ctx),
			  void *ctx)
{
	char path[UPATCH_UPROBE_PATH_MAX], why[WHY_MAX];
	char name[UPATCH_NAME_MAX + 1];
	char dir[PATH_MAX];
	int ret;

	ret = upatch_name_from_bpffs(name, sizeof(name), entry);
	if (!ret)
		ret = path_join(dir, sizeof(dir), BPFFS_UNRESTORED_DIR, entry);
	if (!ret)
		ret = mark_text(dir, XATTR_UNRESTORED_WHY, why, sizeof(why));
	if (ret == -ENODATA)
		return 0;
	if (!ret)
		ret = mark_text(dir, XATTR_UNRESTORED_TARGET, path,
				sizeof(path));
	return ret ? ret : cb(name, path, why, ctx);
}

int upatch_each_unrestored(int (*cb)(const char *name, const char *path,
				     const char *why, void *ctx),
			   void *ctx)
{
	struct dirent *de;
	int ret = 0;
	DIR *dir;

	dir = opendir(BPFFS_UNRESTORED_DIR);
	if (!dir)
		return errno == ENOENT ? 0 : -errno;
	while (!ret) {
		errno = 0;
		de = readdir(dir);
		if (!de) {
			ret = -errno;
			break;
		}
		if (strcmp(de->d_name, ".") && strcmp(de->d_name, ".."))
			ret = unrestored_one(de->d_name, cb, ctx);
	}
	closedir(dir);
	return ret;
}

// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "paths.h"
#include "seal.h"
#include "unit.h"

/*
 * A directory that carries no label, as a state root does before the
 * first init: the helpers then check everything but the label.
 */
static char dir_path[PATH_MAX];
static int dir = -1;

static void new_dir(void)
{
	strscpy_literal(dir_path, "/tmp/shirudo-unit-seal-XXXXXX");
	ASSERT_TRUE(mkdtemp(dir_path));
	dir = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ASSERT_TRUE(dir >= 0);
}

static int remove_entry(const char *path, const struct stat *st, int type,
			struct FTW *ftw)
{
	return remove(path);
}

static void remove_dir(void)
{
	close(dir);
	ASSERT_EQ(nftw(dir_path, remove_entry, 16, FTW_DEPTH | FTW_PHYS), 0);
}

static off_t size_of(const char *name)
{
	struct stat st;

	ASSERT_EQ(fstatat(dir, name, &st, 0), 0);
	return st.st_size;
}

static void mkdir_child_makes_or_takes_one_directory(void)
{
	int fd;

	new_dir();
	fd = seal_mkdir_child(dir, "made", 0700, true);
	ASSERT_TRUE(fd >= 0);
	close(fd);
	EXPECT_EQ(seal_mkdir_child(dir, "made", 0700, true), -EEXIST);
	fd = seal_mkdir_child(dir, "made", 0700, false);
	EXPECT_TRUE(fd >= 0);
	close(fd);

	EXPECT_EQ(seal_mkdir_child(dir, "made/below", 0700, false), -EINVAL);
	EXPECT_EQ(seal_mkdir_child(dir, "..", 0700, false), -EINVAL);
	EXPECT_EQ(seal_mkdir_child(dir, "", 0700, false), -EINVAL);

	fd = openat(dir, "file", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	close(fd);
	EXPECT_EQ(seal_mkdir_child(dir, "file", 0700, false), -ENOTDIR);
	ASSERT_EQ(symlinkat("made", dir, "link"), 0);
	EXPECT_EQ(seal_mkdir_child(dir, "link", 0700, false), -ELOOP);
	remove_dir();
}

static void create_child_makes_or_takes_one_regular_file(void)
{
	int fd;

	new_dir();
	EXPECT_EQ(seal_create_child(dir, "file", O_RDWR, 0600), -ENOENT);
	fd = seal_create_child(dir, "file", O_WRONLY | O_CREAT | O_EXCL, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write(fd, "abc", 3), 3);
	close(fd);
	EXPECT_EQ(seal_create_child(dir, "file", O_WRONLY | O_CREAT | O_EXCL,
				    0600), -EEXIST);
	EXPECT_EQ(size_of("file"), 3);
	fd = seal_create_child(dir, "file", O_RDWR | O_CREAT, 0600);
	EXPECT_TRUE(fd >= 0);
	close(fd);
	EXPECT_EQ(size_of("file"), 3);
	fd = seal_create_child(dir, "file", O_RDWR | O_CREAT | O_TRUNC, 0600);
	EXPECT_TRUE(fd >= 0);
	close(fd);
	EXPECT_EQ(size_of("file"), 0);

	EXPECT_EQ(seal_create_child(dir, "a/b", O_RDWR | O_CREAT, 0600), -EINVAL);
	EXPECT_EQ(seal_create_child(dir, ".", O_RDONLY, 0600), -EINVAL);
	remove_dir();
}

/* What is under the name must be a regular file, and is not truncated first. */
static void create_child_takes_nothing_but_a_regular_file(void)
{
	int fd;

	new_dir();
	ASSERT_EQ(mkdirat(dir, "sub", 0700), 0);
	EXPECT_EQ(seal_create_child(dir, "sub", O_RDONLY, 0600), -EINVAL);
	EXPECT_EQ(seal_create_child(dir, "sub", O_RDWR | O_CREAT, 0600), -EISDIR);
	ASSERT_EQ(mkfifoat(dir, "fifo", 0600), 0);
	EXPECT_EQ(seal_create_child(dir, "fifo", O_RDONLY | O_CREAT | O_TRUNC,
				    0600), -EINVAL);

	fd = openat(dir, "target", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write(fd, "abc", 3), 3);
	close(fd);
	ASSERT_EQ(symlinkat("target", dir, "link"), 0);
	EXPECT_EQ(seal_create_child(dir, "link", O_RDWR | O_CREAT | O_TRUNC,
				    0600), -ELOOP);
	EXPECT_EQ(size_of("target"), 3);
	ASSERT_EQ(symlinkat("missing", dir, "dangling"), 0);
	EXPECT_EQ(seal_create_child(dir, "dangling", O_RDWR | O_CREAT, 0600),
		  -ELOOP);
	EXPECT_EQ(faccessat(dir, "missing", F_OK, 0), -1);
	remove_dir();
}

static void a_child_on_another_mount_is_refused(void)
{
	char source[PATH_MAX], target[PATH_MAX];

	if (geteuid())
		unit_skip("needs root for a private bind mount");
	if (unshare(CLONE_NEWNS))
		unit_skip("cannot make a mount namespace");
	ASSERT_EQ(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), 0);
	new_dir();
	ASSERT_EQ(mkdirat(dir, "source", 0700), 0);
	ASSERT_EQ(mkdirat(dir, "alias", 0700), 0);
	ASSERT_TRUE(strsprintf(source, sizeof(source), "%s/source", dir_path) > 0);
	ASSERT_TRUE(strsprintf(target, sizeof(target), "%s/alias", dir_path) > 0);
	ASSERT_EQ(mount(source, target, NULL, MS_BIND, NULL), 0);
	EXPECT_EQ(seal_mkdir_child(dir, "alias", 0700, false), -EXDEV);
	EXPECT_EQ(seal_mkdir_child(dir, "alias", 0700, true), -EEXIST);
	ASSERT_EQ(umount(target), 0);

	/* A file bound over a file is no more shirudo's than a directory. */
	close(seal_create_child(dir, "one", O_WRONLY | O_CREAT | O_EXCL, 0600));
	close(seal_create_child(dir, "two", O_WRONLY | O_CREAT | O_EXCL, 0600));
	ASSERT_TRUE(strsprintf(source, sizeof(source), "%s/one", dir_path) > 0);
	ASSERT_TRUE(strsprintf(target, sizeof(target), "%s/two", dir_path) > 0);
	ASSERT_EQ(mount(source, target, NULL, MS_BIND, NULL), 0);
	EXPECT_EQ(seal_create_child(dir, "two", O_RDWR | O_CREAT | O_TRUNC,
				    0600), -EXDEV);
	EXPECT_EQ(seal_open_child(dir, "two", O_RDONLY), -EXDEV);
	ASSERT_EQ(umount(target), 0);
	remove_dir();
}

static void output_appears_only_when_published(void)
{
	struct seal_output out, other;
	char path[PATH_MAX];

	new_dir();
	ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/package.bee", dir_path) > 0);
	ASSERT_EQ(seal_output_stage(&out, path, 0600), 0);
	ASSERT_EQ(write(out.fd, "partial", 7), 7);
	seal_output_close(&out);
	EXPECT_EQ(faccessat(dir, "package.bee", F_OK, 0), -1);
	EXPECT_EQ(errno, ENOENT);
	ASSERT_EQ(seal_output_stage(&out, path, 0600), 0);
	ASSERT_EQ(write(out.fd, "done", 4), 4);
	ASSERT_EQ(seal_output_stage(&other, path, 0600), 0);
	EXPECT_EQ(seal_output_publish(&out, true), 0);
	seal_output_close(&out);
	EXPECT_EQ(seal_output_publish(&other, true), -EEXIST);
	seal_output_close(&other);
	EXPECT_EQ(seal_output_stage(&out, path, 0600), -EEXIST);
	EXPECT_EQ(size_of("package.bee"), 4);
	remove_dir();
}

/* The bytes of the file called name in dir, at most size of them. */
static ssize_t bytes_of(const char *name, char *bytes, size_t size)
{
	ssize_t got;
	int fd;

	fd = openat(dir, name, O_RDONLY | O_CLOEXEC);
	ASSERT_TRUE(fd >= 0);
	got = read(fd, bytes, size);
	close(fd);
	return got;
}

static void a_commit_ends_text_with_a_newline_and_leaves_bytes_as_they_are(void)
{
	static const char record[] = { 'A', 'T', '\0', '\n', 'C' };
	struct seal_output out;
	char path[PATH_MAX];
	char bytes[16];

	new_dir();
	ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/report.json", dir_path) > 0);
	ASSERT_EQ(seal_output_create(&out, path, 0600), 0);
	ASSERT_EQ(seal_output_commit(&out, "{}", 2), 0);
	ASSERT_EQ(bytes_of("report.json", bytes, sizeof(bytes)), 3);
	EXPECT_MEMEQ(bytes, "{}\n", 3);

	ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/dumps.rec", dir_path) > 0);
	ASSERT_EQ(seal_output_create(&out, path, 0600), 0);
	ASSERT_EQ(seal_output_commit_bytes(&out, record, sizeof(record)), 0);
	ASSERT_EQ(bytes_of("dumps.rec", bytes, sizeof(bytes)), (ssize_t)sizeof(record));
	EXPECT_MEMEQ(bytes, record, sizeof(record));

	ASSERT_EQ(seal_output_create(&out, path, 0600), 0);
	ASSERT_EQ(seal_output_commit_bytes(&out, record, 0), 0);
	EXPECT_EQ(size_of("dumps.rec"), 0);
	remove_dir();
}

static const char *path_of(const char *name)
{
	static char path[PATH_MAX];

	ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/%s", dir_path, name) > 0);
	return path;
}

static void new_file(const char *name)
{
	int fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);

	ASSERT_TRUE(fd >= 0);
	close(fd);
}

/* Only root sets a security xattr, and not every file system takes one. */
static void new_labeled_dir(void)
{
	__u64 bits = 0;

	if (geteuid())
		unit_skip("needs root to set a security xattr");
	new_dir();
	new_file("probe");
	if (setxattr(path_of("probe"), XATTR_POLICY, &bits, sizeof(bits), 0)) {
		remove_dir();
		unit_skip("the scratch file system takes no security xattr");
	}
}

/* The policy label of the entry itself, 0 for one without a label. */
static __u64 label_of(const char *name)
{
	__u64 bits = 0;
	ssize_t n;

	n = lgetxattr(path_of(name), XATTR_POLICY, &bits, sizeof(bits));
	if (n < 0 && errno == ENODATA)
		return 0;
	ASSERT_EQ(n, (ssize_t)sizeof(bits));
	return bits;
}

static int set_label(const char *path, const char *pattern, __u64 bits,
		     struct policy_labeled *labeled)
{
	const struct policy_label label = { .path = path, .pattern = pattern, .bits = bits };

	return policy_label_set(-1, &label, labeled);
}

static int read_label(const char *path, const char *pattern, __u64 bits,
		      struct policy_labeled *labeled)
{
	const struct policy_label label = { .path = path, .pattern = pattern, .bits = bits };

	return policy_label_read(-1, &label, labeled);
}

static void a_policy_label_takes_the_bits_and_keeps_the_ones_it_had(void)
{
	struct policy_labeled labeled;
	__u64 had = 0x8;

	new_labeled_dir();
	new_file("server");
	ASSERT_EQ(symlinkat("server", dir, "link"), 0);
	EXPECT_EQ(set_label(path_of("server"), NULL, 0x2, &labeled), 0);
	EXPECT_UEQ(labeled.files, 1);
	EXPECT_UEQ(labeled.lacking, 0);
	EXPECT_UEQ(label_of("server"), 0x2);

	ASSERT_EQ(setxattr(path_of("server"), XATTR_POLICY, &had, sizeof(had), 0), 0);
	EXPECT_EQ(set_label(path_of("link"), NULL, 0x6, &labeled), 0);
	EXPECT_UEQ(labeled.files, 1);
	EXPECT_UEQ(label_of("server"), 0xe);
	EXPECT_UEQ(label_of("link"), 0);
	remove_dir();
}

static void a_pattern_labels_the_regular_files_it_matches_and_no_link(void)
{
	struct policy_labeled labeled;
	char path[PATH_MAX];

	new_labeled_dir();
	new_file("match-a");
	new_file("match-b");
	new_file("other");
	ASSERT_EQ(mkdirat(dir, "match-dir", 0700), 0);
	ASSERT_EQ(symlinkat("other", dir, "match-link"), 0);
	ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/match-*", dir_path) > 0);
	EXPECT_EQ(set_label(path, strrchr(path, '/') + 1, 0x20, &labeled), 0);
	EXPECT_UEQ(labeled.files, 2);
	EXPECT_UEQ(labeled.lacking, 0);
	EXPECT_UEQ(label_of("match-a"), 0x20);
	EXPECT_UEQ(label_of("match-b"), 0x20);
	EXPECT_UEQ(label_of("other"), 0);
	EXPECT_UEQ(label_of("match-dir"), 0);

	ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/none-?", dir_path) > 0);
	EXPECT_EQ(set_label(path, strrchr(path, '/') + 1, 0x20, &labeled), 0);
	EXPECT_UEQ(labeled.files, 0);
	remove_dir();
}

static void a_read_counts_the_files_without_the_bits_and_changes_none(void)
{
	struct policy_labeled labeled;
	char path[PATH_MAX];

	new_labeled_dir();
	new_file("match-a");
	new_file("match-b");
	EXPECT_EQ(read_label(path_of("match-a"), NULL, 0x1, &labeled), 0);
	EXPECT_UEQ(labeled.files, 1);
	EXPECT_UEQ(labeled.lacking, 1);
	EXPECT_UEQ(label_of("match-a"), 0);

	ASSERT_EQ(set_label(path_of("match-a"), NULL, 0x1, &labeled), 0);
	EXPECT_EQ(read_label(path_of("match-a"), NULL, 0x1, &labeled), 0);
	EXPECT_UEQ(labeled.lacking, 0);
	EXPECT_EQ(read_label(path_of("match-a"), NULL, 0x3, &labeled), 0);
	EXPECT_UEQ(labeled.lacking, 1);

	ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/match-?", dir_path) > 0);
	EXPECT_EQ(read_label(path, strrchr(path, '/') + 1, 0x1, &labeled), 0);
	EXPECT_UEQ(labeled.files, 2);
	EXPECT_UEQ(labeled.lacking, 1);
	EXPECT_UEQ(label_of("match-b"), 0);
	remove_dir();
}

static void a_label_is_of_the_file_in_the_root_it_is_given(void)
{
	static const char matches[] = "/match-*";
	const struct policy_label by_pattern = {
		.path = matches, .pattern = matches + 1, .bits = 0x1,
	};
	const struct policy_label outside = { .path = path_of("server"), .bits = 0x4 };
	const struct policy_label relative = { .path = "server", .bits = 0x4 };
	const struct policy_label by_link = { .path = "/link", .bits = 0x4 };
	const struct policy_label server = { .path = "/server", .bits = 0x4 };
	struct policy_labeled labeled;

	new_labeled_dir();
	new_file("server");
	new_file("match-a");
	/* An absolute link, which a process with that root follows inside it. */
	ASSERT_EQ(symlinkat("/server", dir, "link"), 0);
	EXPECT_EQ(policy_label_set(dir, &by_link, &labeled), 0);
	EXPECT_UEQ(labeled.files, 1);
	EXPECT_UEQ(label_of("server"), 0x4);
	EXPECT_EQ(policy_label_set(dir, &by_pattern, &labeled), 0);
	EXPECT_UEQ(labeled.files, 1);
	EXPECT_UEQ(label_of("match-a"), 0x1);
	EXPECT_EQ(policy_label_read(dir, &server, &labeled), 0);
	EXPECT_UEQ(labeled.lacking, 0);
	EXPECT_EQ(policy_label_read(dir, &outside, &labeled), -ENOENT);
	EXPECT_EQ(policy_label_read(dir, &relative, &labeled), -EINVAL);
	remove_dir();
}

/* The label is for the file of one inode number. */
static bool names_inode(int fd, const void *arg)
{
	const ino_t *ino = arg;
	struct stat st;

	return !fstat(fd, &st) && st.st_ino == *ino;
}

static void a_label_for_some_files_leaves_the_others_as_they_are(void)
{
	struct policy_label label = { .bits = 0x3, .names = names_inode };
	struct policy_labeled labeled;
	char path[PATH_MAX];
	struct stat st;

	new_labeled_dir();
	new_file("match-a");
	new_file("match-b");
	ASSERT_EQ(fstatat(dir, "match-a", &st, 0), 0);
	label.arg = &st.st_ino;
	ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/match-*", dir_path) > 0);
	label.path = path;
	label.pattern = strrchr(path, '/') + 1;

	EXPECT_EQ(policy_label_read(-1, &label, &labeled), 0);
	EXPECT_UEQ(labeled.files, 2);
	EXPECT_UEQ(labeled.lacking, 1);
	EXPECT_EQ(policy_label_set(-1, &label, &labeled), 0);
	EXPECT_UEQ(labeled.files, 2);
	EXPECT_UEQ(labeled.changed, 1);
	EXPECT_UEQ(labeled.lacking, 0);
	EXPECT_UEQ(label_of("match-a"), 0x3);
	EXPECT_UEQ(label_of("match-b"), 0);

	label.path = path_of("match-b");
	label.pattern = NULL;
	EXPECT_EQ(policy_label_set(-1, &label, &labeled), 0);
	EXPECT_UEQ(labeled.files, 1);
	EXPECT_UEQ(labeled.changed, 0);
	EXPECT_UEQ(labeled.lacking, 0);
	EXPECT_UEQ(label_of("match-b"), 0);
	remove_dir();
}

static void a_label_of_what_is_not_there_is_an_error(void)
{
	struct policy_labeled labeled;
	char path[PATH_MAX];

	new_labeled_dir();
	EXPECT_EQ(set_label(path_of("gone"), NULL, 0x1, &labeled), -ENOENT);
	EXPECT_EQ(read_label(path_of("gone"), NULL, 0x1, &labeled), -ENOENT);
	ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/gone/match-*", dir_path) > 0);
	EXPECT_EQ(set_label(path, strrchr(path, '/') + 1, 0x1, &labeled),
		  -ENOENT);
	EXPECT_UEQ(labeled.files, 0);
	remove_dir();
}

static const struct unit_case cases[] = {
	UNIT_CASE(mkdir_child_makes_or_takes_one_directory),
	UNIT_CASE(create_child_makes_or_takes_one_regular_file),
	UNIT_CASE(create_child_takes_nothing_but_a_regular_file),
	UNIT_CASE(a_child_on_another_mount_is_refused),
	UNIT_CASE(output_appears_only_when_published),
	UNIT_CASE(a_commit_ends_text_with_a_newline_and_leaves_bytes_as_they_are),
	UNIT_CASE(a_policy_label_takes_the_bits_and_keeps_the_ones_it_had),
	UNIT_CASE(a_pattern_labels_the_regular_files_it_matches_and_no_link),
	UNIT_CASE(a_read_counts_the_files_without_the_bits_and_changes_none),
	UNIT_CASE(a_label_is_of_the_file_in_the_root_it_is_given),
	UNIT_CASE(a_label_for_some_files_leaves_the_others_as_they_are),
	UNIT_CASE(a_label_of_what_is_not_there_is_an_error),
	{}
};

UNIT_SUITE(seal, cases);

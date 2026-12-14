// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "attach.h"
#include "elf_target.h"
#include "elf_test.h"
#include "io.h"
#include "malloc.h"
#include "paths.h"
#include "unit.h"
#include "upatch.h"
#include "upatch_files.h"
#include "upatch_probes.h"

#define BIT	0x100ULL

static char dir[PATH_MAX];
static char target[PATH_MAX];
static char other[PATH_MAX];

struct seen {
	int	nr;
	char	path[PATH_MAX];
	char	why[64];
};

static int note(const char *path, const char *why, void *ctx)
{
	struct seen *seen = ctx;

	seen->nr++;
	if (strscpy(seen->path, path, sizeof(seen->path)) < 0 ||
	    strscpy(seen->why, why, sizeof(seen->why)) < 0)
		return -E2BIG;
	return 0;
}

static void use_dir(void)
{
	const char *tmp = getenv("TMPDIR");

	ASSERT_TRUE(strsprintf(dir, sizeof(dir), "%s/shirudo-unit-files-XXXXXX",
			       tmp && tmp[0] ? tmp : "/tmp") > 0);
	ASSERT_TRUE(mkdtemp(dir));
	ASSERT_TRUE(strsprintf(target, sizeof(target), "%s/target", dir) > 0);
	ASSERT_TRUE(strsprintf(other, sizeof(other), "%s/other", dir) > 0);
}

static void drop_dir(void)
{
	unlink(target);
	unlink(other);
	rmdir(dir);
}

static void write_file(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);

	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, text, strlen(text)), 0);
	ASSERT_EQ(close(fd), 0);
}

/* This suite's binary: an ELF with a build ID where the linker gives one. */
static void copy_self(const char *path)
{
	int in = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
	int out = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0700);
	struct stat st;
	off_t off = 0;

	ASSERT_TRUE(in >= 0 && out >= 0);
	ASSERT_EQ(fstat(in, &st), 0);
	while (off < st.st_size)
		ASSERT_TRUE(sendfile(out, in, &off, st.st_size - off) > 0);
	close(in);
	ASSERT_EQ(close(out), 0);
}

/* The walk opens a probed file through a procfs of its own, which root alone may mount. */
static void need_root(void)
{
	if (geteuid())
		unit_skip("needs root to mount a procfs");
}

/* One uprobe program on target, as a load of that file leaves it. */
static void probe_target(struct prog_spec *spec, struct upatch_probed *probed)
{
	struct stat st;
	int fd, ret;

	use_dir();
	copy_self(target);
	*spec = (struct prog_spec){
		.kind = UPATCH_ATTACH_UPROBE_MULTI,
		.uprobe_path = target,
	};
	fd = open(target, O_RDONLY | O_CLOEXEC);
	ASSERT_TRUE(fd >= 0);
	ret = elf_build_id_fd(fd, spec->build_id, &spec->build_id_len);
	ASSERT_EQ(fstat(fd, &st), 0);
	close(fd);
	if (ret) {
		drop_dir();
		unit_skip("this suite's binary has no build ID");
	}
	probed->dev = st.st_dev;
	probed->ino = st.st_ino;
}

static int uncovered(const struct prog_spec *specs, __u32 nr_progs,
		     const struct upatch_probed *probed, size_t nr_probed,
		     struct seen *seen)
{
	struct upatch_files files = {
		.specs = specs,
		.nr_progs = nr_progs,
		.probed = probed,
		.nr_probed = nr_probed,
	};

	return upatch_files_each_uncovered(&files, note, seen);
}

static void the_probed_file_is_covered(void)
{
	struct upatch_probed probed;
	struct prog_spec spec;
	struct seen seen = {};

	need_root();
	probe_target(&spec, &probed);
	EXPECT_EQ(uncovered(&spec, 1, &probed, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 0);
	drop_dir();
}

static void a_copy_renamed_over_it_is_reported(void)
{
	struct upatch_probed probed;
	struct prog_spec spec;
	struct seen seen = {};

	need_root();
	probe_target(&spec, &probed);
	copy_self(other);
	ASSERT_EQ(rename(other, target), 0);
	EXPECT_EQ(uncovered(&spec, 1, &probed, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.path, target);
	EXPECT_STREQ(seen.why, "replaced by a copy of the same build");
	drop_dir();
}

static void another_file_renamed_over_it_is_reported(void)
{
	struct upatch_probed probed;
	struct prog_spec spec;
	struct seen seen = {};

	need_root();
	probe_target(&spec, &probed);
	write_file(other, "not the build the upatch was made for");
	ASSERT_EQ(rename(other, target), 0);
	EXPECT_EQ(uncovered(&spec, 1, &probed, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.why, "replaced by another build");
	drop_dir();
}

static void other_bytes_in_the_same_inode_are_reported(void)
{
	struct upatch_probed probed;
	struct prog_spec spec;
	struct seen seen = {};

	need_root();
	probe_target(&spec, &probed);
	write_file(target, "written over the probed file");
	EXPECT_EQ(uncovered(&spec, 1, &probed, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.why, "rewritten in place");
	drop_dir();
}

static void a_path_without_a_file_is_not_reported(void)
{
	struct upatch_probed probed;
	struct prog_spec spec;
	struct seen seen = {};

	probe_target(&spec, &probed);
	ASSERT_EQ(unlink(target), 0);
	EXPECT_EQ(uncovered(&spec, 1, &probed, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 0);
	drop_dir();
}

/* Root makes such a path with a symbolic link to itself. */
static void a_path_that_cannot_be_read_is_reported_and_the_walk_goes_on(void)
{
	struct upatch_probed probed[2];
	struct prog_spec specs[2];
	struct seen seen = {};

	need_root();
	probe_target(&specs[1], &probed[1]);
	specs[0] = specs[1];
	specs[0].uprobe_path = other;
	probed[0] = probed[1];
	ASSERT_EQ(symlink(other, other), 0);
	EXPECT_EQ(uncovered(specs, 2, probed, 2, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.path, other);
	EXPECT_STREQ(seen.why, "cannot be read");
	write_file(target, "written over the probed file");
	EXPECT_EQ(uncovered(specs, 2, probed, 2, &seen), 0);
	EXPECT_EQ(seen.nr, 3);
	EXPECT_STREQ(seen.path, target);
	EXPECT_STREQ(seen.why, "rewritten in place");
	drop_dir();
}

static void two_programs_on_one_path_report_it_once(void)
{
	struct upatch_probed probed[2];
	struct prog_spec specs[3];
	struct seen seen = {};

	probe_target(&specs[0], &probed[0]);
	specs[1] = (struct prog_spec){ .kind = UPATCH_ATTACH_KPROBE_MULTI };
	specs[2] = specs[0];
	probed[1] = probed[0];
	copy_self(other);
	ASSERT_EQ(rename(other, target), 0);
	EXPECT_EQ(uncovered(specs, 3, probed, 2, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	drop_dir();
}

static void a_record_short_of_the_programs_is_refused(void)
{
	struct upatch_probed probed[2];
	struct prog_spec specs[2];
	struct seen seen = {};

	need_root();
	probe_target(&specs[0], &probed[0]);
	specs[1] = specs[0];
	EXPECT_EQ(uncovered(specs, 2, probed, 1, &seen), -ENODATA);
	EXPECT_EQ(uncovered(specs, 2, probed, 0, &seen), -ENODATA);
	EXPECT_EQ(seen.nr, 0);
	drop_dir();
}

/* A label that gives the file at path, or the files of its pattern, the bit. */
static void label_of(struct attach_label *label, const char *path, __u64 bit)
{
	*label = (struct attach_label){ .bit = bit };
	ASSERT_TRUE(strscpy(label->path, path, sizeof(label->path)) > 0);
}

static int unlabeled(struct attach_label *labels, __u32 nr, struct seen *seen)
{
	struct attach_plan plan = { .labels = labels, .nr_labels = nr };
	struct upatch_files files = { .plan = &plan };

	return upatch_files_each_uncovered(&files, note, seen);
}

/* Root alone writes a security xattr, and not every file system keeps one. */
static bool set_label(const char *path, __u64 label)
{
	return !setxattr(path, XATTR_POLICY, &label, sizeof(label), 0);
}

static void a_file_without_its_bit_is_reported(void)
{
	struct attach_label label;
	struct seen seen = {};

	use_dir();
	write_file(target, "labeled by path");
	label_of(&label, target, BIT);
	EXPECT_EQ(unlabeled(&label, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.path, target);
	EXPECT_STREQ(seen.why, "no policy label");
	if (set_label(target, BIT << 1)) {
		EXPECT_EQ(unlabeled(&label, 1, &seen), 0);
		EXPECT_EQ(seen.nr, 2);
	}
	drop_dir();
}

static void a_file_with_its_bit_is_covered(void)
{
	struct attach_label label;
	struct seen seen = {};

	use_dir();
	write_file(target, "labeled by path");
	label_of(&label, target, BIT);
	if (!set_label(target, BIT | 1)) {
		drop_dir();
		unit_skip("cannot set a security xattr here");
	}
	EXPECT_EQ(unlabeled(&label, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 0);
	drop_dir();
}

static void a_label_on_no_file_is_not_reported(void)
{
	struct attach_label label;
	char pattern[PATH_MAX];
	struct seen seen = {};

	use_dir();
	label_of(&label, target, BIT);
	EXPECT_EQ(unlabeled(&label, 1, &seen), 0);
	ASSERT_TRUE(strsprintf(pattern, sizeof(pattern), "%s/gone/*.so",
			       dir) > 0);
	label_of(&label, pattern, BIT);
	EXPECT_EQ(unlabeled(&label, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 0);
	drop_dir();
}

static void a_label_that_cannot_be_read_is_reported_and_the_walk_goes_on(void)
{
	struct attach_label labels[2];
	struct seen seen = {};

	use_dir();
	ASSERT_EQ(symlink(other, other), 0);
	write_file(target, "a file without its label");
	label_of(&labels[0], other, BIT);
	label_of(&labels[1], target, BIT);
	EXPECT_EQ(unlabeled(labels, 2, &seen), 0);
	EXPECT_EQ(seen.nr, 2);
	EXPECT_STREQ(seen.path, target);
	EXPECT_STREQ(seen.why, "no policy label");
	drop_dir();
}

static void a_pattern_in_a_directory_that_cannot_be_read_is_reported(void)
{
	struct attach_label label;
	char pattern[PATH_MAX];
	struct seen seen = {};

	use_dir();
	ASSERT_EQ(symlink(other, other), 0);
	ASSERT_TRUE(strsprintf(pattern, sizeof(pattern), "%s/*.so", other) > 0);
	label_of(&label, pattern, BIT);
	EXPECT_EQ(unlabeled(&label, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.why, "cannot be read");
	drop_dir();
}

static void a_pattern_reports_its_regular_files(void)
{
	char pattern[PATH_MAX], lib[PATH_MAX], link[PATH_MAX];
	struct attach_label label;
	struct seen seen = {};

	use_dir();
	ASSERT_TRUE(strsprintf(pattern, sizeof(pattern), "%s/*.so", dir) > 0);
	ASSERT_TRUE(strsprintf(lib, sizeof(lib), "%s/lib.so", dir) > 0);
	ASSERT_TRUE(strsprintf(link, sizeof(link), "%s/link.so", dir) > 0);
	write_file(target, "no match");
	write_file(lib, "a match");
	ASSERT_EQ(symlink(target, link), 0);
	label_of(&label, pattern, BIT);
	EXPECT_EQ(unlabeled(&label, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.path, lib);
	unlink(link);
	unlink(lib);
	drop_dir();
}

static void a_replaced_file_is_reported_once(void)
{
	struct attach_label label;
	struct attach_plan plan = { .labels = &label, .nr_labels = 1 };
	struct upatch_probed probed;
	struct upatch_files files;
	struct prog_spec spec;
	struct seen seen = {};

	need_root();
	probe_target(&spec, &probed);
	label_of(&label, target, BIT);
	files = (struct upatch_files){
		.specs = &spec,
		.nr_progs = 1,
		.probed = &probed,
		.nr_probed = 1,
		.plan = &plan,
	};
	EXPECT_EQ(upatch_files_each_uncovered(&files, note, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.why, "no policy label");
	copy_self(other);
	ASSERT_EQ(rename(other, target), 0);
	seen.nr = 0;
	EXPECT_EQ(upatch_files_each_uncovered(&files, note, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.why, "replaced by a copy of the same build");
	drop_dir();
}

static void labels_are_checked_past_a_short_record(void)
{
	struct attach_label label;
	struct attach_plan plan = { .labels = &label, .nr_labels = 1 };
	struct upatch_probed probed;
	struct upatch_files files;
	struct prog_spec spec;
	struct seen seen = {};

	probe_target(&spec, &probed);
	label_of(&label, target, BIT);
	files = (struct upatch_files){
		.specs = &spec,
		.nr_progs = 1,
		.plan = &plan,
	};
	EXPECT_EQ(upatch_files_each_uncovered(&files, note, &seen), -ENODATA);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.why, "no policy label");
	drop_dir();
}

static void a_file_short_of_one_of_its_bits_is_reported(void)
{
	struct attach_label labels[2];
	struct seen seen = {};

	use_dir();
	write_file(target, "labeled with two bits");
	label_of(&labels[0], target, BIT);
	label_of(&labels[1], target, BIT << 1);
	if (!set_label(target, BIT)) {
		drop_dir();
		unit_skip("cannot set a security xattr here");
	}
	EXPECT_EQ(unlabeled(labels, 2, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.why, "no policy label");
	ASSERT_TRUE(set_label(target, BIT | BIT << 1));
	EXPECT_EQ(unlabeled(labels, 2, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	drop_dir();
}

static void write_elf(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);

	ASSERT_TRUE(fd >= 0);
	elf_test_write(fd);
	close(fd);
}

/* The same for the files of the build elf_test_write() gives, or of another. */
static void label_of_build(struct attach_label *label, const char *path, bool another)
{
	label_of(label, path, BIT);
	memcpy(label->build_id, elf_test_build_id, ELF_TEST_BUILD_ID_LEN);
	label->build_id_len = ELF_TEST_BUILD_ID_LEN;
	if (another)
		label->build_id[0] ^= 0xff;
}

static void a_label_of_a_build_reports_the_files_of_that_build_alone(void)
{
	struct attach_label label;
	char pattern[PATH_MAX];
	struct seen seen = {};

	use_dir();
	write_elf(target);
	write_file(other, "no ELF file, and so of no build");
	ASSERT_TRUE(strsprintf(pattern, sizeof(pattern), "%s/*", dir) > 0);
	label_of_build(&label, pattern, false);
	EXPECT_EQ(unlabeled(&label, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.path, target);

	seen = (struct seen){};
	label_of_build(&label, other, false);
	EXPECT_EQ(unlabeled(&label, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 0);
	label_of_build(&label, target, true);
	EXPECT_EQ(unlabeled(&label, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 0);
	drop_dir();
}

static const struct prog_spec plan_specs[] = {
	{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_UPROBE_PLAN },
	{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_UPROBE_PLAN },
};

/* A link of the program into target, for the build elf_test_write() gives or another. */
static void link_of(struct attach_probe *probe, __u32 program, bool another)
{
	*probe = (struct attach_probe){
		.program = program, .build_id_len = ELF_TEST_BUILD_ID_LEN,
		.offset = 0x40, .skip_refused = true,
	};
	memcpy(probe->build_id, elf_test_build_id, ELF_TEST_BUILD_ID_LEN);
	if (another)
		probe->build_id[0] ^= 0xff;
	ASSERT_TRUE(strscpy(probe->file, target, sizeof(probe->file)) > 0);
}

/*
 * What the links of the plan leave uncovered, with the first nr_pinned of
 * them pinned in the file target names now.
 */
static int unprobed(struct attach_probe *links, __u32 nr, __u32 nr_pinned,
		    struct seen *seen)
{
	struct attach_plan plan = { .probes = links, .nr_probes = nr };
	struct upatch_files files = { .plan = &plan };
	struct upatch_probes probes;
	struct probe_pins pins = {};
	struct stat st = {};
	__u32 i;
	int ret;

	if (nr_pinned) {
		ASSERT_EQ(stat(target, &st), 0);
		pins.links = xcalloc(nr_pinned, sizeof(*pins.links));
		if (!pins.links)
			abort();
		pins.nr = nr_pinned;
	}
	for (i = 0; i < nr_pinned; i++) {
		pins.links[i] = (struct probe_pinned){
			.named = { .dev = st.st_dev, .ino = st.st_ino },
			.program = links[i].program, .offset = links[i].offset,
			.cookie = links[i].cookie,
		};
		ASSERT_EQ(upatch_probe_id(&links[i], pins.links[i].named.id), 0);
	}
	ASSERT_EQ(upatch_probes_compare(-1, &plan, plan_specs, &pins, &probes), 0);
	files.probes = &probes;
	ret = upatch_files_each_uncovered(&files, note, seen);
	upatch_probes_free(&probes);
	return ret;
}

static void a_file_with_the_links_of_its_build_is_covered(void)
{
	struct attach_probe links[4];
	struct seen seen = {};

	need_root();
	use_dir();
	write_elf(target);
	/* A table of two builds for two programs, the file's build first. */
	link_of(&links[0], 0, false);
	link_of(&links[1], 1, false);
	link_of(&links[2], 0, true);
	link_of(&links[3], 1, true);
	EXPECT_EQ(unprobed(links, 4, 2, &seen), 0);
	EXPECT_EQ(seen.nr, 0);
	drop_dir();
}

static void a_file_short_of_a_link_of_its_build_is_reported(void)
{
	struct attach_probe links[2];
	struct seen seen = {};

	need_root();
	use_dir();
	write_elf(target);
	link_of(&links[0], 0, false);
	link_of(&links[1], 1, false);
	EXPECT_EQ(unprobed(links, 2, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.path, target);
	EXPECT_STREQ(seen.why, "a link of its plan is not attached");

	/* A copy that took the place of the file holds none of them. */
	seen = (struct seen){};
	ASSERT_EQ(unlink(target), 0);
	write_elf(other);
	ASSERT_EQ(rename(other, target), 0);
	EXPECT_EQ(unprobed(links, 2, 0, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	drop_dir();
}

static void a_file_of_a_build_without_a_link_is_reported_whatever_the_link_asks(void)
{
	struct attach_probe links[3];
	struct seen seen = {};

	need_root();
	use_dir();
	write_elf(target);
	link_of(&links[0], 0, true);
	EXPECT_EQ(unprobed(links, 1, 0, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.path, target);
	EXPECT_STREQ(seen.why, "a build its plan does not cover");
	links[0].skip_refused = false;
	EXPECT_EQ(unprobed(links, 1, 0, &seen), 0);
	EXPECT_EQ(seen.nr, 2);

	/* The plan has the file's build for one of its two programs alone. */
	seen = (struct seen){};
	link_of(&links[0], 0, false);
	link_of(&links[1], 0, true);
	link_of(&links[2], 1, true);
	EXPECT_EQ(unprobed(links, 3, 1, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.why, "a build its plan does not cover");
	drop_dir();
}

static void a_file_that_refuses_a_link_is_reported(void)
{
	struct attach_probe link;
	struct seen seen = {};

	need_root();
	use_dir();
	write_elf(target);
	link_of(&link, 0, false);
	link.expect_len = 1;
	link.expect[0] = 0xcc;
	EXPECT_EQ(unprobed(&link, 1, 0, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.why, "refuses a link of its plan");
	drop_dir();
}

static void a_planned_path_without_a_regular_file_is_not_reported(void)
{
	struct attach_probe link;
	struct seen seen = {};

	use_dir();
	link_of(&link, 0, false);
	EXPECT_EQ(unprobed(&link, 1, 0, &seen), 0);
	ASSERT_EQ(mkdir(target, 0700), 0);
	EXPECT_EQ(unprobed(&link, 1, 0, &seen), 0);
	EXPECT_EQ(seen.nr, 0);
	ASSERT_EQ(rmdir(target), 0);
	drop_dir();
}

static void a_planned_path_that_cannot_be_read_is_reported_and_the_walk_goes_on(void)
{
	struct attach_probe links[2];
	struct seen seen = {};

	need_root();
	use_dir();
	ASSERT_EQ(symlink(other, other), 0);
	write_elf(target);
	link_of(&links[0], 0, false);
	ASSERT_TRUE(strscpy(links[0].file, other, sizeof(links[0].file)) > 0);
	link_of(&links[1], 0, false);
	EXPECT_EQ(unprobed(links, 2, 0, &seen), 0);
	EXPECT_EQ(seen.nr, 2);
	EXPECT_STREQ(seen.path, target);
	EXPECT_STREQ(seen.why, "a link of its plan is not attached");
	drop_dir();
}

static void a_file_reported_for_its_links_is_not_reported_for_its_label(void)
{
	struct attach_plan plan = { .nr_probes = 1, .nr_labels = 1 };
	struct upatch_files files = { .plan = &plan };
	struct upatch_probes probes;
	struct probe_pins none = {};
	struct attach_label label;
	struct attach_probe link;
	struct seen seen = {};

	need_root();
	use_dir();
	write_elf(target);
	link_of(&link, 0, false);
	label_of(&label, target, BIT);
	plan.probes = &link;
	plan.labels = &label;
	ASSERT_EQ(upatch_probes_compare(-1, &plan, plan_specs, &none, &probes), 0);
	files.probes = &probes;
	EXPECT_EQ(upatch_files_each_uncovered(&files, note, &seen), 0);
	EXPECT_EQ(seen.nr, 1);
	EXPECT_STREQ(seen.why, "a link of its plan is not attached");
	upatch_probes_free(&probes);
	drop_dir();
}

static const struct unit_case cases[] = {
	UNIT_CASE(the_probed_file_is_covered),
	UNIT_CASE(a_copy_renamed_over_it_is_reported),
	UNIT_CASE(another_file_renamed_over_it_is_reported),
	UNIT_CASE(other_bytes_in_the_same_inode_are_reported),
	UNIT_CASE(a_path_without_a_file_is_not_reported),
	UNIT_CASE(a_path_that_cannot_be_read_is_reported_and_the_walk_goes_on),
	UNIT_CASE(two_programs_on_one_path_report_it_once),
	UNIT_CASE(a_record_short_of_the_programs_is_refused),
	UNIT_CASE(a_file_without_its_bit_is_reported),
	UNIT_CASE(a_file_with_its_bit_is_covered),
	UNIT_CASE(a_label_on_no_file_is_not_reported),
	UNIT_CASE(a_label_that_cannot_be_read_is_reported_and_the_walk_goes_on),
	UNIT_CASE(a_pattern_in_a_directory_that_cannot_be_read_is_reported),
	UNIT_CASE(a_pattern_reports_its_regular_files),
	UNIT_CASE(a_replaced_file_is_reported_once),
	UNIT_CASE(labels_are_checked_past_a_short_record),
	UNIT_CASE(a_file_short_of_one_of_its_bits_is_reported),
	UNIT_CASE(a_label_of_a_build_reports_the_files_of_that_build_alone),
	UNIT_CASE(a_file_with_the_links_of_its_build_is_covered),
	UNIT_CASE(a_file_short_of_a_link_of_its_build_is_reported),
	UNIT_CASE(a_file_of_a_build_without_a_link_is_reported_whatever_the_link_asks),
	UNIT_CASE(a_file_that_refuses_a_link_is_reported),
	UNIT_CASE(a_planned_path_without_a_regular_file_is_not_reported),
	UNIT_CASE(a_planned_path_that_cannot_be_read_is_reported_and_the_walk_goes_on),
	UNIT_CASE(a_file_reported_for_its_links_is_not_reported_for_its_label),
	{}
};

UNIT_SUITE(upatch_files, cases);

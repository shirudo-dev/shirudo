// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "attach.h"
#include "elf_test.h"
#include "hex.h"
#include "malloc.h"
#include "unit.h"
#include "upatch.h"
#include "upatch_probes.h"

#define LIBRARY	"libssl.so.3"

static const struct prog_spec specs[] = {
	{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_UPROBE_PLAN },
	{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_URETPROBE_PLAN },
};

/*
 * A link of the first program into the library, of the build
 * elf_test_write() gives. A plan names a file by its absolute path: a
 * name is one of the scratch directory.
 */
static void probe_into(struct attach_probe *probe, const char *file)
{
	char dir[PATH_MAX] = "";

	*probe = (struct attach_probe){
		.program = 0, .build_id_len = ELF_TEST_BUILD_ID_LEN,
		.offset = 0x40, .cookie = 0x78008b,
	};
	memcpy(probe->build_id, elf_test_build_id, ELF_TEST_BUILD_ID_LEN);
	if (*file != '/')
		ASSERT_TRUE(getcwd(dir, sizeof(dir)));
	ASSERT_TRUE(strsprintf(probe->file, sizeof(probe->file), "%s%s%s", dir,
			       *file == '/' ? "" : "/", file) > 0);
}

/* The library of that build, or of another when the first byte of its ID is changed. */
static void write_library(const char *name, bool another_build, struct stat *st)
{
	int fd = open(name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	const __u8 other = 0x11;

	ASSERT_TRUE(fd >= 0);
	elf_test_write(fd);
	if (another_build)
		ASSERT_EQ(pwrite(fd, &other, 1, offsetof(struct elf_test_file, id)), 1);
	ASSERT_EQ(fstat(fd, st), 0);
	close(fd);
}

/* A compare opens each file through a procfs of its own, which root alone may mount. */
static void need_root(void)
{
	if (geteuid())
		unit_skip("needs root to mount a procfs");
}

/* The pins a scan gives, which a compare takes over. */
static void pins_of(struct probe_pins *pins, const struct probe_pinned *links, __u32 nr)
{
	pins->links = xcalloc(nr, sizeof(*links));
	if (!pins->links)
		abort();
	memcpy(pins->links, links, nr * sizeof(*links));
	pins->nr = nr;
}

/* The pin of the link in the file of st. */
static void pinned_in(struct probe_pinned *pinned, const struct attach_probe *probe,
		      const struct stat *st)
{
	*pinned = (struct probe_pinned){
		.named = { .dev = st->st_dev, .ino = st->st_ino },
		.program = probe->program, .offset = probe->offset,
		.cookie = probe->cookie,
		.retprobe = specs[probe->program].kind == UPATCH_ATTACH_URETPROBE_PLAN,
	};
	ASSERT_EQ(upatch_probe_id(probe, pinned->named.id), 0);
}

static void an_id_is_the_hash_of_what_makes_a_link(void)
{
	struct attach_probe probe;
	__u8 id[UPATCH_PROBE_ID_LEN];
	char hex[2 * sizeof(id) + 1];

	probe_into(&probe, "/usr/lib/libssl.so.3");
	probe.program = 1;
	probe.offset = 0x35920;
	ASSERT_EQ(upatch_probe_id(&probe, id), 0);
	hex_encode(id, sizeof(id), hex);
	EXPECT_STREQ(hex, "a8c5116412172a5579b8dd0a418c96ee");
}

static void an_id_follows_each_field_that_makes_a_link(void)
{
	__u8 id[UPATCH_PROBE_ID_LEN], other[UPATCH_PROBE_ID_LEN];
	struct attach_probe probe, changed;

	probe_into(&probe, "/usr/lib/libssl.so.3");
	ASSERT_EQ(upatch_probe_id(&probe, id), 0);

	changed = probe;
	changed.program = 1;
	ASSERT_EQ(upatch_probe_id(&changed, other), 0);
	EXPECT_TRUE(memcmp(id, other, sizeof(id)) != 0);
	changed = probe;
	changed.offset++;
	ASSERT_EQ(upatch_probe_id(&changed, other), 0);
	EXPECT_TRUE(memcmp(id, other, sizeof(id)) != 0);
	changed = probe;
	changed.cookie += 1ULL << 40;
	ASSERT_EQ(upatch_probe_id(&changed, other), 0);
	EXPECT_TRUE(memcmp(id, other, sizeof(id)) != 0);
	changed = probe;
	changed.build_id_len--;
	ASSERT_EQ(upatch_probe_id(&changed, other), 0);
	EXPECT_TRUE(memcmp(id, other, sizeof(id)) != 0);
	changed = probe;
	changed.file[1] = 'o';
	ASSERT_EQ(upatch_probe_id(&changed, other), 0);
	EXPECT_TRUE(memcmp(id, other, sizeof(id)) != 0);

	changed = probe;
	changed.skip_refused = true;
	changed.expect[0] = 0xf3;
	changed.expect_len = 1;
	ASSERT_EQ(upatch_probe_id(&changed, other), 0);
	EXPECT_MEMEQ(id, other, sizeof(id));
}

static void a_link_whose_file_is_of_its_build_is_to_attach(void)
{
	struct attach_plan plan = { .nr_probes = 1 };
	struct upatch_probes probes;
	struct probe_pins none = {};
	struct attach_probe probe;
	struct unit_tmpdir tmp;
	struct stat st;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-probes");
	write_library(LIBRARY, false, &st);
	probe_into(&probe, LIBRARY);
	plan.probes = &probe;
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &none, &probes), 0);
	ASSERT_UEQ(probes.nr_status, 1);
	EXPECT_EQ(probes.status[0].state, UPATCH_LINK_PENDING);
	EXPECT_TRUE(probes.status[0].to_attach);
	EXPECT_EQ(probes.status[0].file_err, 0);
	EXPECT_STREQ(probes.status[0].reason, "not attached");
	ASSERT_TRUE(probes.status[0].file && probes.status[0].file->fd >= 0);
	EXPECT_TRUE(probes.status[0].file->dev == st.st_dev &&
		    probes.status[0].file->ino == st.st_ino);
	EXPECT_UEQ(probes.status[0].file->size, sizeof(struct elf_test_file));
	EXPECT_FALSE(upatch_probes_applied(&probes));
	upatch_probes_free(&probes);
	unlink(LIBRARY);
	unit_tmpdir_leave(&tmp);
}

static void drop_layers(struct unit_tmpdir *tmp)
{
	unlink("lower/" LIBRARY);
	rmdir("work/work");
	rmdir("lower");
	rmdir("upper");
	rmdir("work");
	rmdir("merged");
	unit_tmpdir_leave(tmp);
}

/* The compare still takes the file for one of the build, and says that it takes no link. */
static void a_file_on_overlayfs_is_marked_as_one(void)
{
	struct attach_plan plan = { .nr_probes = 2 };
	struct attach_probe probe[2];
	struct upatch_probes probes;
	struct probe_pins none = {};
	struct unit_tmpdir tmp;
	struct stat st;

	need_root();
	if (unshare(CLONE_NEWNS))
		unit_skip("cannot make a mount namespace");
	ASSERT_EQ(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), 0);
	unit_tmpdir_enter(&tmp, "shirudo-unit-probes");
	ASSERT_EQ(mkdir("lower", 0700), 0);
	ASSERT_EQ(mkdir("upper", 0700), 0);
	ASSERT_EQ(mkdir("work", 0700), 0);
	ASSERT_EQ(mkdir("merged", 0700), 0);
	write_library("lower/" LIBRARY, false, &st);
	if (mount("overlay", "merged", "overlay", 0,
		  "lowerdir=lower,upperdir=upper,workdir=work")) {
		drop_layers(&tmp);
		unit_skip("cannot mount an overlay here");
	}
	probe_into(&probe[0], "merged/" LIBRARY);
	probe_into(&probe[1], "lower/" LIBRARY);
	plan.probes = probe;
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &none, &probes), 0);
	EXPECT_TRUE(probes.status[0].file->overlay);
	EXPECT_TRUE(probes.status[0].to_attach);
	EXPECT_EQ(probes.status[0].state, UPATCH_LINK_REFUSED);
	EXPECT_STREQ(probes.status[0].reason, "its file is on overlayfs");
	EXPECT_FALSE(probes.status[1].file->overlay);
	EXPECT_TRUE(probes.status[1].to_attach);
	EXPECT_EQ(probes.status[1].state, UPATCH_LINK_PENDING);
	upatch_probes_free(&probes);
	EXPECT_EQ(umount("merged"), 0);
	drop_layers(&tmp);
}

static void a_link_with_a_pin_in_its_file_is_attached(void)
{
	struct attach_plan plan = { .nr_probes = 1 };
	struct upatch_probes probes;
	struct probe_pinned pinned;
	struct attach_probe probe;
	struct unit_tmpdir tmp;
	struct probe_pins pins;
	struct stat st;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-probes");
	write_library(LIBRARY, false, &st);
	probe_into(&probe, LIBRARY);
	plan.probes = &probe;
	pinned_in(&pinned, &probe, &st);
	pins_of(&pins, &pinned, 1);
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &pins, &probes), 0);
	EXPECT_UEQ(pins.nr, 0);
	EXPECT_EQ(probes.status[0].state, UPATCH_LINK_ATTACHED);
	EXPECT_FALSE(probes.status[0].to_attach);
	EXPECT_TRUE(!probes.status[0].reason);
	EXPECT_TRUE(probes.planned[0]);
	EXPECT_TRUE(upatch_probes_applied(&probes));
	upatch_probes_free(&probes);
	unlink(LIBRARY);
	unit_tmpdir_leave(&tmp);
}

/* A server started before an upgrade still runs the file the link is in. */
static void a_link_stays_in_a_file_that_its_path_no_longer_names(void)
{
	struct attach_plan plan = { .nr_probes = 1 };
	struct upatch_probes probes;
	struct probe_pinned pinned;
	struct stat before, after;
	struct attach_probe probe;
	struct unit_tmpdir tmp;
	struct probe_pins pins;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-probes");
	write_library("before", false, &before);
	probe_into(&probe, LIBRARY);
	probe.skip_refused = true;
	plan.probes = &probe;
	pinned_in(&pinned, &probe, &before);

	write_library(LIBRARY, true, &after);
	pins_of(&pins, &pinned, 1);
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &pins, &probes), 0);
	EXPECT_EQ(probes.status[0].state, UPATCH_LINK_ATTACHED);
	EXPECT_EQ(probes.status[0].file_err, -ESTALE);
	EXPECT_TRUE(probes.planned[0]);
	EXPECT_TRUE(upatch_probes_applied(&probes));
	upatch_probes_free(&probes);

	ASSERT_EQ(unlink(LIBRARY), 0);
	pins_of(&pins, &pinned, 1);
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &pins, &probes), 0);
	EXPECT_EQ(probes.status[0].state, UPATCH_LINK_ATTACHED);
	EXPECT_EQ(probes.status[0].file_err, -ENOENT);
	EXPECT_TRUE(upatch_probes_applied(&probes));
	upatch_probes_free(&probes);
	unlink("before");
	unit_tmpdir_leave(&tmp);
}

/* The same build installed again is another inode, which new processes map. */
static void a_link_goes_into_a_new_file_of_its_build_as_well(void)
{
	struct attach_plan plan = { .nr_probes = 1 };
	struct upatch_probes probes;
	struct probe_pinned pinned[2];
	struct stat before, after;
	struct attach_probe probe;
	struct unit_tmpdir tmp;
	struct probe_pins pins;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-probes");
	write_library("before", false, &before);
	write_library(LIBRARY, false, &after);
	probe_into(&probe, LIBRARY);
	plan.probes = &probe;
	pinned_in(&pinned[0], &probe, &before);
	pins_of(&pins, pinned, 1);
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &pins, &probes), 0);
	EXPECT_EQ(probes.status[0].state, UPATCH_LINK_PENDING);
	EXPECT_TRUE(probes.status[0].to_attach);
	EXPECT_TRUE(probes.planned[0]);
	EXPECT_FALSE(upatch_probes_applied(&probes));
	upatch_probes_free(&probes);

	pinned_in(&pinned[1], &probe, &after);
	pins_of(&pins, pinned, 2);
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &pins, &probes), 0);
	EXPECT_EQ(probes.status[0].state, UPATCH_LINK_ATTACHED);
	EXPECT_TRUE(probes.planned[0] && probes.planned[1]);
	EXPECT_TRUE(upatch_probes_applied(&probes));
	upatch_probes_free(&probes);
	unlink("before");
	unlink(LIBRARY);
	unit_tmpdir_leave(&tmp);
}

static void status_without_pins(const struct attach_probe *probe,
				struct probe_status *status)
{
	struct attach_plan plan = { .nr_probes = 1 };
	struct upatch_probes probes;
	struct probe_pins none = {};

	plan.probes = (struct attach_probe *)probe;
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &none, &probes), 0);
	*status = probes.status[0];
	status->file = NULL;
	EXPECT_TRUE(upatch_probes_applied(&probes));
	upatch_probes_free(&probes);
}

static void a_link_without_a_file_of_its_build_is_left_out_or_waits(void)
{
	struct probe_status status;
	struct attach_probe probe;
	struct unit_tmpdir tmp;
	struct stat st;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-probes");
	probe_into(&probe, LIBRARY);
	status_without_pins(&probe, &status);
	EXPECT_EQ(status.state, UPATCH_LINK_PENDING);
	EXPECT_FALSE(status.to_attach);
	EXPECT_EQ(status.file_err, -ENOENT);
	EXPECT_STREQ(status.reason, "its file is absent");
	probe.skip_refused = true;
	status_without_pins(&probe, &status);
	EXPECT_EQ(status.state, UPATCH_LINK_SKIPPED);
	EXPECT_FALSE(status.to_attach);
	EXPECT_STREQ(status.reason, "its file is absent");

	write_library(LIBRARY, true, &st);
	status_without_pins(&probe, &status);
	EXPECT_EQ(status.state, UPATCH_LINK_SKIPPED);
	EXPECT_EQ(status.file_err, -ESTALE);
	EXPECT_STREQ(status.reason, "its file is of another build");
	probe.skip_refused = false;
	status_without_pins(&probe, &status);
	EXPECT_EQ(status.state, UPATCH_LINK_PENDING);
	EXPECT_FALSE(status.to_attach);
	ASSERT_EQ(unlink(LIBRARY), 0);

	ASSERT_EQ(mkdir(LIBRARY, 0700), 0);
	probe.skip_refused = true;
	status_without_pins(&probe, &status);
	EXPECT_EQ(status.state, UPATCH_LINK_SKIPPED);
	EXPECT_STREQ(status.reason, "its path names no regular file");
	ASSERT_EQ(rmdir(LIBRARY), 0);
	unit_tmpdir_leave(&tmp);
}

/* What one compare says of a link whose file is there, without pins. */
static void status_in_its_file(const struct attach_probe *probe,
			       struct probe_status *status)
{
	struct attach_plan plan = { .nr_probes = 1 };
	struct upatch_probes probes;
	struct probe_pins none = {};

	plan.probes = (struct attach_probe *)probe;
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &none, &probes), 0);
	*status = probes.status[0];
	status->file = NULL;
	EXPECT_FALSE(upatch_probes_applied(&probes));
	upatch_probes_free(&probes);
}

/*
 * The offset of probe_into() is where the program header starts, with
 * PT_NOTE in its first four bytes. A pass tries a link the file refuses
 * again, as root can write other bytes into the file.
 */
static void a_link_whose_file_holds_other_bytes_is_refused_or_left_out(void)
{
	static const char why[] = "its file does not hold what the link expects at its offset";
	struct probe_status status;
	struct attach_probe probe;
	struct unit_tmpdir tmp;
	struct stat st;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-probes");
	write_library(LIBRARY, false, &st);
	probe_into(&probe, LIBRARY);
	probe.expect[0] = PT_NOTE;
	probe.expect_len = 4;
	status_in_its_file(&probe, &status);
	EXPECT_EQ(status.state, UPATCH_LINK_PENDING);
	EXPECT_STREQ(status.reason, "not attached");

	probe.expect[3] = 1;
	status_in_its_file(&probe, &status);
	EXPECT_EQ(status.state, UPATCH_LINK_REFUSED);
	EXPECT_TRUE(status.to_attach);
	EXPECT_EQ(status.file_err, 0);
	EXPECT_STREQ(status.reason, why);
	probe.skip_refused = true;
	status_in_its_file(&probe, &status);
	EXPECT_EQ(status.state, UPATCH_LINK_SKIPPED);
	EXPECT_TRUE(status.to_attach);
	EXPECT_STREQ(status.reason, why);

	probe.expect_len = 0;
	probe.offset = sizeof(struct elf_test_file);
	status_in_its_file(&probe, &status);
	EXPECT_EQ(status.state, UPATCH_LINK_SKIPPED);
	EXPECT_STREQ(status.reason, why);
	probe.offset--;
	status_in_its_file(&probe, &status);
	EXPECT_EQ(status.state, UPATCH_LINK_PENDING);
	probe.expect_len = 2;
	status_in_its_file(&probe, &status);
	EXPECT_EQ(status.state, UPATCH_LINK_SKIPPED);
	ASSERT_EQ(unlink(LIBRARY), 0);
	unit_tmpdir_leave(&tmp);
}

static void the_files_of_a_plan_are_those_of_the_root_given(void)
{
	static const char library[] = "/shirudo-unit-probes-" LIBRARY;
	struct attach_plan plan = { .nr_probes = 1 };
	struct upatch_probes probes;
	struct probe_pins none = {};
	struct attach_probe probe;
	struct unit_tmpdir tmp;
	struct stat st;
	int root;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-probes");
	write_library(library + 1, false, &st);
	probe_into(&probe, library);
	plan.probes = &probe;
	root = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ASSERT_TRUE(root >= 0);
	ASSERT_EQ(upatch_probes_compare(root, &plan, specs, &none, &probes), 0);
	EXPECT_TRUE(probes.status[0].to_attach);
	ASSERT_TRUE(probes.status[0].file->fd >= 0);
	EXPECT_TRUE(probes.status[0].file->ino == st.st_ino);
	upatch_probes_free(&probes);
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &none, &probes), 0);
	EXPECT_EQ(probes.status[0].file_err, -ENOENT);
	upatch_probes_free(&probes);
	close(root);
	ASSERT_EQ(unlink(library + 1), 0);
	unit_tmpdir_leave(&tmp);
}

/* A pin is its link's only when the kernel reports what the plan names. */
static void a_pin_the_plan_does_not_name_is_not_planned(void)
{
	struct attach_plan plan = { .nr_probes = 1 };
	struct probe_pinned pinned[5];
	struct upatch_probes probes;
	struct attach_probe probe;
	struct unit_tmpdir tmp;
	struct probe_pins pins;
	struct stat st;
	__u32 i;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-probes");
	write_library(LIBRARY, false, &st);
	probe_into(&probe, LIBRARY);
	plan.probes = &probe;
	for (i = 0; i < ARRAY_SIZE(pinned); i++)
		pinned_in(&pinned[i], &probe, &st);
	pinned[0].named.id[0] ^= 1;
	pinned[1].offset++;
	pinned[2].cookie++;
	pinned[3].retprobe = true;
	pinned[4].program = UINT32_MAX;
	pins_of(&pins, pinned, ARRAY_SIZE(pinned));
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &pins, &probes), 0);
	for (i = 0; i < ARRAY_SIZE(pinned); i++)
		EXPECT_FALSE(probes.planned[i]);
	EXPECT_EQ(probes.status[0].state, UPATCH_LINK_PENDING);
	EXPECT_TRUE(probes.status[0].to_attach);
	EXPECT_FALSE(upatch_probes_applied(&probes));
	upatch_probes_free(&probes);
	unlink(LIBRARY);
	unit_tmpdir_leave(&tmp);
}

static void a_return_probe_is_the_pin_of_a_return_program(void)
{
	struct attach_plan plan = { .nr_probes = 1 };
	struct upatch_probes probes;
	struct probe_pinned pinned;
	struct attach_probe probe;
	struct unit_tmpdir tmp;
	struct probe_pins pins;
	struct stat st;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-probes");
	write_library(LIBRARY, false, &st);
	probe_into(&probe, LIBRARY);
	probe.program = 1;
	plan.probes = &probe;
	pinned_in(&pinned, &probe, &st);
	EXPECT_TRUE(pinned.retprobe);
	pins_of(&pins, &pinned, 1);
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &pins, &probes), 0);
	EXPECT_EQ(probes.status[0].state, UPATCH_LINK_ATTACHED);
	upatch_probes_free(&probes);
	unlink(LIBRARY);
	unit_tmpdir_leave(&tmp);
}

static void the_links_of_a_path_share_one_open_file(void)
{
	struct attach_plan plan = { .nr_probes = 3 };
	struct attach_probe probe[3];
	struct upatch_probes probes;
	struct probe_pins none = {};
	struct unit_tmpdir tmp;
	struct stat st;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-probes");
	write_library(LIBRARY, false, &st);
	probe_into(&probe[0], LIBRARY);
	probe_into(&probe[1], LIBRARY);
	probe[1].offset = 0x80;
	probe_into(&probe[2], "libcrypto.so.3");
	plan.probes = probe;
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &none, &probes), 0);
	EXPECT_UEQ(probes.nr_files, 2);
	EXPECT_TRUE(probes.status[0].file == probes.status[1].file);
	EXPECT_TRUE(probes.status[0].file != probes.status[2].file);
	EXPECT_EQ(probes.status[2].file_err, -ENOENT);
	upatch_probes_free(&probes);
	unlink(LIBRARY);
	unit_tmpdir_leave(&tmp);
}

static void a_plan_without_links_into_files_has_nothing_to_do(void)
{
	struct attach_plan plan = {};
	struct upatch_probes probes;
	struct probe_pinned pinned = { .program = 0 };
	struct probe_pins pins = {};

	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &pins, &probes), 0);
	EXPECT_TRUE(upatch_probes_applied(&probes));
	upatch_probes_free(&probes);

	pins_of(&pins, &pinned, 1);
	ASSERT_EQ(upatch_probes_compare(-1, &plan, specs, &pins, &probes), 0);
	EXPECT_FALSE(upatch_probes_applied(&probes));
	upatch_probes_free(&probes);
}

static void a_refusal_has_a_text_and_an_errno(void)
{
	EXPECT_EQ(probe_attach_errno(PROBE_ERR_SITE), -ESTALE);
	EXPECT_EQ(probe_attach_errno(PROBE_ERR_REFUSED), -EINVAL);
	EXPECT_EQ(probe_attach_errno(PROBE_ERR_OVERLAY), -EMEDIUMTYPE);
	EXPECT_EQ(probe_attach_errno(-EACCES), -EACCES);
	EXPECT_STREQ(probe_attach_strerror(PROBE_ERR_REFUSED),
		     "the kernel takes no probe at the offset");
	EXPECT_STREQ(probe_attach_strerror(-ENOENT), strerror(ENOENT));
}

static const struct unit_case cases[] = {
	UNIT_CASE(an_id_is_the_hash_of_what_makes_a_link),
	UNIT_CASE(an_id_follows_each_field_that_makes_a_link),
	UNIT_CASE(a_link_whose_file_is_of_its_build_is_to_attach),
	UNIT_CASE(a_file_on_overlayfs_is_marked_as_one),
	UNIT_CASE(a_link_with_a_pin_in_its_file_is_attached),
	UNIT_CASE(a_link_stays_in_a_file_that_its_path_no_longer_names),
	UNIT_CASE(a_link_goes_into_a_new_file_of_its_build_as_well),
	UNIT_CASE(a_link_without_a_file_of_its_build_is_left_out_or_waits),
	UNIT_CASE(a_link_whose_file_holds_other_bytes_is_refused_or_left_out),
	UNIT_CASE(a_pin_the_plan_does_not_name_is_not_planned),
	UNIT_CASE(a_return_probe_is_the_pin_of_a_return_program),
	UNIT_CASE(the_links_of_a_path_share_one_open_file),
	UNIT_CASE(the_files_of_a_plan_are_those_of_the_root_given),
	UNIT_CASE(a_plan_without_links_into_files_has_nothing_to_do),
	UNIT_CASE(a_refusal_has_a_text_and_an_errno),
	{}
};

UNIT_SUITE(upatch_probes, cases);

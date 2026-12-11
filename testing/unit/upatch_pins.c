// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "paths.h"
#include "unit.h"
#include "upatch_pins.h"
#include "upatch_pins_test.h"

/*
 * readdir() fails only when the kernel or the libc makes it fail, which a
 * test cannot ask for, so these count the reads down and report EIO for the
 * one after the last, as a read that fails partway through does. opendir()
 * opens the directory of the case, because the pin path that the readers
 * resolve is not a directory the test may write. The readers call
 * readdir64, which readdir is with _FILE_OFFSET_BITS=64.
 */
static char test_dir[PATH_MAX];
static int reads_left = -1;

DIR *__real_opendir(const char *path);
DIR *__wrap_opendir(const char *path);
DIR *__wrap_opendir(const char *path)
{
	return __real_opendir(test_dir[0] ? test_dir : path);
}

struct dirent *__real_readdir64(DIR *d);
struct dirent *__wrap_readdir64(DIR *d);
struct dirent *__wrap_readdir64(DIR *d)
{
	if (reads_left == 0) {
		errno = EIO;
		return NULL;
	}
	if (reads_left > 0)
		reads_left--;
	return __real_readdir64(d);
}

/*
 * A record is an xattr of a directory in the private bpffs, which a test
 * cannot write, so getxattr() answers a case that set a record as the
 * kernel does: ENODATA without a value, ERANGE for one the buffer cannot
 * hold.
 */
static const char *record, *record_dir;
static size_t record_len;
static bool record_set;

ssize_t __wrap_getxattr(const char *path, const char *name, void *value,
			size_t size)
{
	if (!record_set)
		return __real_getxattr(path, name, value, size);
	if (!record || strcmp(path, record_dir) ||
	    strcmp(name, XATTR_UPROBE_PATH)) {
		errno = ENODATA;
		return -1;
	}
	if (record_len > size) {
		errno = ERANGE;
		return -1;
	}
	memcpy(value, record, record_len);
	return (ssize_t)record_len;
}

static void uprobe_path_record(const char *dir, const char *value, size_t len)
{
	record_dir = dir;
	record = value;
	record_len = len;
	record_set = true;
}

static void read_entries_of(const char *dir, int reads)
{
	ASSERT_TRUE(strscpy(test_dir, dir, sizeof(test_dir)) >= 0);
	reads_left = reads;
}

static void read_entries_of_no_dir(void)
{
	test_dir[0] = '\0';
	reads_left = -1;
}

static void names_are_parsed_strictly(void)
{
	static const char * const ignored[] = {
		"link_", "link_07", "link_1x", "link_-1", "link_+1",
		"link_4294967296", "link_ 1", "links", "xdp_prog_",
		"xdp_prog_01", "xdp_prog_a", "test", "maps", "serializers",
		".", "..",
	};
	struct upatch_pins pins = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(ignored); i++)
		upatch_pins_note(&pins, ignored[i]);
	EXPECT_FALSE(pins.has_link);
	EXPECT_UEQ(pins.nr_links, 0);
	EXPECT_UEQ(pins.nr_dev_progs, 0);
	EXPECT_FALSE(upatch_pins_loaded(&pins));
}

static void lowest_index_is_kept_in_any_order(void)
{
	struct upatch_pins pins = {};

	upatch_pins_note(&pins, "link_7");
	upatch_pins_note(&pins, "link_4294967295");
	upatch_pins_note(&pins, "link_2");
	upatch_pins_note(&pins, "xdp_prog_3");
	upatch_pins_note(&pins, "xdp_prog_1");
	EXPECT_UEQ(pins.nr_links, 3);
	EXPECT_UEQ(pins.first_link, 2);
	EXPECT_UEQ(pins.nr_dev_progs, 2);
	EXPECT_UEQ(pins.first_dev_prog, 1);
	EXPECT_STREQ(pins.first_dev_pin, "xdp_prog_1");
}

static void loaded_needs_the_first_link_or_a_program(void)
{
	struct upatch_pins pins = {};

	upatch_pins_note(&pins, "link_1");
	EXPECT_FALSE(upatch_pins_loaded(&pins));
	upatch_pins_note(&pins, "link_0");
	EXPECT_TRUE(upatch_pins_loaded(&pins));

	memset(&pins, 0, sizeof(pins));
	upatch_pins_note(&pins, "link");
	EXPECT_TRUE(upatch_pins_loaded(&pins));

	memset(&pins, 0, sizeof(pins));
	upatch_pins_note(&pins, "xdp_prog_4");
	EXPECT_TRUE(upatch_pins_loaded(&pins));
}

static void complete_means_every_link(void)
{
	struct upatch_pins pins = {};

	EXPECT_TRUE(upatch_pins_complete(&pins, 0));
	EXPECT_FALSE(upatch_pins_complete(&pins, 1));
	upatch_pins_note(&pins, "link");
	EXPECT_TRUE(upatch_pins_complete(&pins, 1));

	memset(&pins, 0, sizeof(pins));
	upatch_pins_note(&pins, "link_0");
	EXPECT_FALSE(upatch_pins_complete(&pins, 1));
	EXPECT_FALSE(upatch_pins_complete(&pins, 2));
	upatch_pins_note(&pins, "link_1");
	EXPECT_TRUE(upatch_pins_complete(&pins, 2));
	EXPECT_FALSE(upatch_pins_complete(&pins, 3));

	memset(&pins, 0, sizeof(pins));
	upatch_pins_note(&pins, "link_1");
	upatch_pins_note(&pins, "link_2");
	EXPECT_FALSE(upatch_pins_complete(&pins, 2));

	memset(&pins, 0, sizeof(pins));
	upatch_pins_note(&pins, "link_0");
	upatch_pins_note(&pins, "link_2");
	EXPECT_FALSE(upatch_pins_complete(&pins, 2));
}

static void absent_upatch_has_no_pins(void)
{
	struct upatch_pins pins = { .has_link = true };

	EXPECT_EQ(upatch_pins_read("shirudo-unit-no-such-upatch", &pins),
		  -ENOENT);
	EXPECT_FALSE(pins.has_link);
	EXPECT_EQ(upatch_loaded_pins("shirudo-unit-no-such-upatch"), 0);
	EXPECT_EQ(upatch_pinned("shirudo-unit-no-such-upatch"), 0);
}

static void a_device_program_pin_is_named_for_its_kind(void)
{
	char pin[PATH_MAX], small[8];
	size_t len;

	ASSERT_EQ(upatch_dev_prog_pin(pin, sizeof(pin), "fw", UPATCH_ATTACH_XDP,
				      3), 0);
	len = strlen(pin);
	ASSERT_TRUE(len > strlen("/xdp_prog_3"));
	EXPECT_STREQ(pin + len - strlen("/xdp_prog_3"), "/xdp_prog_3");
	EXPECT_EQ(upatch_dev_prog_pin(small, sizeof(small), "fw",
				      UPATCH_ATTACH_XDP, 3), -ENAMETOOLONG);
	EXPECT_EQ(upatch_dev_prog_pin(pin, sizeof(pin), "fw",
				      UPATCH_ATTACH_KPROBE, 3), -EINVAL);
}

static void the_first_device_program_pin_is_the_one_noted(void)
{
	struct upatch_pins pins = {};
	char pin[PATH_MAX];
	size_t len;

	EXPECT_EQ(upatch_first_dev_prog_pin(pin, sizeof(pin), "fw", &pins),
		  -ENOENT);
	upatch_pins_note(&pins, "xdp_prog_5");
	upatch_pins_note(&pins, "xdp_prog_2");
	ASSERT_EQ(upatch_first_dev_prog_pin(pin, sizeof(pin), "fw", &pins), 0);
	len = strlen(pin);
	ASSERT_TRUE(len > strlen("/xdp_prog_2"));
	EXPECT_STREQ(pin + len - strlen("/xdp_prog_2"), "/xdp_prog_2");
}

static void an_unpinned_device_program_does_not_open(void)
{
	struct upatch_pins pins = {};
	__u32 id = 0;

	EXPECT_TRUE(upatch_dev_prog_open("shirudo-unit-no-such-upatch",
					 UPATCH_ATTACH_XDP, 0, &id) < 0);
	EXPECT_EQ(upatch_dev_prog_open("shirudo-unit-no-such-upatch",
				       UPATCH_ATTACH_KPROBE, 0, &id), -EINVAL);
	EXPECT_EQ(upatch_first_dev_prog_open("shirudo-unit-no-such-upatch",
					     &pins, &id), -ENOENT);
	EXPECT_EQ(id, 0);
}

static void link_pins_read_back_as_links(void)
{
	struct upatch_pins pins = {};
	char pin[64], small[8];

	ASSERT_EQ(upatch_link_pin(pin, sizeof(pin), "/d", 4294967295U), 0);
	EXPECT_STREQ(pin, "/d/link_4294967295");
	upatch_pins_note(&pins, pin + strlen("/d/"));
	EXPECT_UEQ(pins.nr_links, 1);
	EXPECT_UEQ(pins.last_link, 4294967295U);
	EXPECT_EQ(upatch_link_pin(small, sizeof(small), "/d", 10),
		  -ENAMETOOLONG);
}

static void payload_of_absent_upatch_is_enoent(void)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	char name[PATH_MAX];

	EXPECT_EQ(upatch_pin_payload("shirudo-unit-no-such-upatch", payload),
		  -ENOENT);
	memset(name, 'a', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	EXPECT_EQ(upatch_pin_payload(name, payload), -ENAMETOOLONG);
}

static int count_pinned(const char *name, void *ctx)
{
	(*(int *)ctx)++;
	return 0;
}

#define UNIT_PIN_DIR	BPFFS_UPATCHES_DIR "/shirudo~dunit"

static void the_uprobe_path_reads_back_as_a_string(void)
{
	static const char signed_path[] = "/usr/lib/libunit.so.3";
	char path[UPATCH_UPROBE_PATH_MAX];

	uprobe_path_record(UNIT_PIN_DIR, signed_path, strlen(signed_path));
	ASSERT_EQ(upatch_pin_uprobe_path("shirudo.unit", path, sizeof(path)), 0);
	EXPECT_STREQ(path, signed_path);
	ASSERT_EQ(upatch_pin_uprobe_path("shirudo.unit", path,
					 sizeof(signed_path)), 0);
	EXPECT_STREQ(path, signed_path);
}

static void a_uprobe_path_with_a_nul_is_refused(void)
{
	static const char cut[] = "/usr/lib\0/libunit.so.3";
	char path[UPATCH_UPROBE_PATH_MAX];

	uprobe_path_record(UNIT_PIN_DIR, cut, sizeof(cut) - 1);
	EXPECT_EQ(upatch_pin_uprobe_path("shirudo.unit", path, sizeof(path)),
		  -EINVAL);
	uprobe_path_record(UNIT_PIN_DIR, cut, strlen(cut) + 1);
	EXPECT_EQ(upatch_pin_uprobe_path("shirudo.unit", path, sizeof(path)),
		  -EINVAL);
}

static void a_uprobe_path_the_buffer_cannot_hold_is_refused(void)
{
	static const char signed_path[] = "/usr/lib/libunit.so.3";
	char path[sizeof(signed_path) - 1];

	uprobe_path_record(UNIT_PIN_DIR, signed_path, strlen(signed_path));
	EXPECT_EQ(upatch_pin_uprobe_path("shirudo.unit", path, sizeof(path)),
		  -ERANGE);
}

static void a_upatch_without_a_uprobe_has_no_path(void)
{
	char path[UPATCH_UPROBE_PATH_MAX];
	char name[PATH_MAX];

	uprobe_path_record(UNIT_PIN_DIR, NULL, 0);
	EXPECT_EQ(upatch_pin_uprobe_path("shirudo.unit", path, sizeof(path)),
		  -ENODATA);
	memset(name, 'a', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	EXPECT_EQ(upatch_pin_uprobe_path(name, path, sizeof(path)),
		  -ENAMETOOLONG);
}

static void no_pin_directory_is_no_upatch(void)
{
	int seen = 0;

	if (access(BPFFS_UPATCHES_DIR, F_OK) == 0)
		unit_skip("this host has a shirudo pin directory");
	EXPECT_EQ(upatch_each_pinned(count_pinned, &seen), 0);
	EXPECT_EQ(seen, 0);
}

static int count_link(__u32 index, const char *pin, void *ctx)
{
	(*(int *)ctx)++;
	return 0;
}

static void make_entry(const char *dir, const char *name)
{
	char path[PATH_MAX];
	int fd;

	ASSERT_EQ(path_join(path, sizeof(path), dir, name), 0);
	fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	close(fd);
}

static void drop_entry(const char *dir, const char *name)
{
	char path[PATH_MAX];

	ASSERT_EQ(path_join(path, sizeof(path), dir, name), 0);
	ASSERT_EQ(unlink(path), 0);
}

static void pin_entries_are_walked(void)
{
	char dir[] = "/tmp/shirudo-unit-pins-XXXXXX";
	static const char * const entries[] = { "link_0", "link_2", "alpha" };
	struct upatch_pins pins = {};
	size_t i;
	int seen = 0;

	ASSERT_TRUE(mkdtemp(dir));
	for (i = 0; i < ARRAY_SIZE(entries); i++)
		make_entry(dir, entries[i]);

	read_entries_of(dir, -1);
	EXPECT_EQ(upatch_pins_read("shirudo-unit-pins", &pins), 0);
	EXPECT_UEQ(pins.nr_links, 2);
	EXPECT_UEQ(pins.first_link, 0);
	EXPECT_UEQ(pins.last_link, 2);
	EXPECT_EQ(upatch_each_link("shirudo-unit-pins", count_link, &seen), 0);
	EXPECT_UEQ(seen, 2);
	seen = 0;
	EXPECT_EQ(upatch_each_pinned(count_pinned, &seen), 0);
	EXPECT_UEQ(seen, ARRAY_SIZE(entries));
	read_entries_of_no_dir();

	for (i = 0; i < ARRAY_SIZE(entries); i++)
		drop_entry(dir, entries[i]);
	ASSERT_EQ(rmdir(dir), 0);
}

struct walked_names {
	char	text[64];
};

static int note_pinned(const char *name, void *ctx)
{
	struct walked_names *walked = ctx;
	size_t len = strlen(walked->text);

	return strsprintf(walked->text + len, sizeof(walked->text) - len,
			  "%s ", name) < 0;
}

/* A directory gives its entries in an order of its own. */
static void pinned_upatches_are_walked_by_name(void)
{
	char dir[] = "/tmp/shirudo-unit-pins-XXXXXX";
	static const char * const entries[] = {
		"net-b", "zeta", "alpha", "net", "net-a", "Alpha",
	};
	struct walked_names walked = {};
	size_t i;

	ASSERT_TRUE(mkdtemp(dir));
	for (i = 0; i < ARRAY_SIZE(entries); i++)
		make_entry(dir, entries[i]);
	read_entries_of(dir, -1);
	EXPECT_EQ(upatch_each_pinned(note_pinned, &walked), 0);
	read_entries_of_no_dir();
	EXPECT_STREQ(walked.text, "Alpha alpha net net-a net-b zeta ");
	for (i = 0; i < ARRAY_SIZE(entries); i++)
		drop_entry(dir, entries[i]);
	ASSERT_EQ(rmdir(dir), 0);
}

static void a_failed_readdir_is_an_error(void)
{
	char dir[] = "/tmp/shirudo-unit-pins-XXXXXX";
	struct upatch_pins pins = {};
	int seen = 0;

	ASSERT_TRUE(mkdtemp(dir));
	/* Read the "." and ".." of the empty directory, then fail. */
	read_entries_of(dir, 2);
	EXPECT_EQ(upatch_pins_read("shirudo-unit-pins", &pins), -EIO);
	EXPECT_UEQ(pins.nr_links, 0);
	reads_left = 2;
	EXPECT_EQ(upatch_loaded_pins("shirudo-unit-pins"), -EIO);
	reads_left = 2;
	EXPECT_EQ(upatch_each_link("shirudo-unit-pins", count_link, &seen),
		  -EIO);
	EXPECT_UEQ(seen, 0);
	reads_left = 2;
	EXPECT_EQ(upatch_each_pinned(count_pinned, &seen), -EIO);
	EXPECT_UEQ(seen, 0);
	read_entries_of_no_dir();
	ASSERT_EQ(rmdir(dir), 0);
}

static void a_failed_read_leaves_no_pins(void)
{
	char dir[] = "/tmp/shirudo-unit-pins-XXXXXX";
	static const char * const entries[] = { "link", "link_0", "link_1" };
	struct upatch_pins pins = {};
	size_t i;

	ASSERT_TRUE(mkdtemp(dir));
	for (i = 0; i < ARRAY_SIZE(entries); i++)
		make_entry(dir, entries[i]);

	/* Four reads succeed, "." and ".." among them: two pins at least. */
	read_entries_of(dir, 4);
	EXPECT_EQ(upatch_pins_read("shirudo-unit-pins", &pins), -EIO);
	EXPECT_FALSE(pins.has_link);
	EXPECT_UEQ(pins.nr_links, 0);
	EXPECT_FALSE(upatch_pins_loaded(&pins));
	read_entries_of_no_dir();

	for (i = 0; i < ARRAY_SIZE(entries); i++)
		drop_entry(dir, entries[i]);
	ASSERT_EQ(rmdir(dir), 0);
}

static void a_program_that_goes_into_files_has_a_pin_of_its_own(void)
{
	struct upatch_pins pins = {};
	char pin[PATH_MAX];
	size_t len;

	upatch_pins_note(&pins, "xdp_prog_5");
	upatch_pins_note(&pins, "uprobe_prog_2");
	upatch_pins_note(&pins, "uprobe_prog_02");
	EXPECT_UEQ(pins.nr_dev_progs, 2);
	EXPECT_UEQ(pins.nr_file_progs, 1);
	EXPECT_STREQ(pins.first_dev_pin, "uprobe_prog_2");
	EXPECT_TRUE(upatch_pins_loaded(&pins));
	ASSERT_EQ(upatch_dev_prog_pin(pin, sizeof(pin), "tls",
				      UPATCH_ATTACH_UPROBE_PLAN, 2), 0);
	len = strlen(pin);
	ASSERT_TRUE(len > strlen("/uprobe_prog_2"));
	EXPECT_STREQ(pin + len - strlen("/uprobe_prog_2"), "/uprobe_prog_2");
	ASSERT_EQ(upatch_dev_prog_pin(pin, sizeof(pin), "tls",
				      UPATCH_ATTACH_URETPROBE_PLAN, 7), 0);
	len = strlen(pin);
	EXPECT_STREQ(pin + len - strlen("/uprobe_prog_7"), "/uprobe_prog_7");
	EXPECT_EQ(upatch_dev_prog_pin(pin, sizeof(pin), "tls",
				      UPATCH_ATTACH_UPROBE, 2), -EINVAL);
}

#define PROBE_ID	"a8c5116412172a5579b8dd0a418c96ee"

static const struct upatch_probe_pin probe_pin = {
	.id = { 0xa8, 0xc5, 0x11, 0x64, 0x12, 0x17, 0x2a, 0x55,
		0x79, 0xb8, 0xdd, 0x0a, 0x41, 0x8c, 0x96, 0xee },
	.dev = 0xfc00, .ino = 0x240638,
};

static void the_pin_of_a_link_into_a_file_names_the_link_and_the_file(void)
{
	static const char entry[] = "/uprobe_link_" PROBE_ID "_fc00_240638";
	struct upatch_pins pins = {};
	char pin[PATH_MAX], small[40];
	size_t len;

	ASSERT_EQ(upatch_probe_link_pin(pin, sizeof(pin), "tls", &probe_pin), 0);
	len = strlen(pin);
	ASSERT_TRUE(len > strlen(entry));
	EXPECT_STREQ(pin + len - strlen(entry), entry);
	EXPECT_EQ(upatch_probe_link_pin(small, sizeof(small), "tls", &probe_pin),
		  -ENAMETOOLONG);
	/* It is neither a numbered link nor a program pin. */
	upatch_pins_note(&pins, entry + 1);
	EXPECT_UEQ(pins.nr_links, 0);
	EXPECT_UEQ(pins.nr_dev_progs, 0);
	EXPECT_FALSE(upatch_pins_loaded(&pins));
}

struct probe_pins_seen {
	struct upatch_probe_pin	named[4];
	__u32			nr;
};

static int note_probe_pin(const struct upatch_probe_pin *named, const char *pin,
			  void *ctx)
{
	struct probe_pins_seen *seen = ctx;

	if (seen->nr == ARRAY_SIZE(seen->named))
		return -E2BIG;
	seen->named[seen->nr++] = *named;
	return 0;
}

static bool probe_pin_seen(const struct probe_pins_seen *seen, __u64 dev, __u64 ino)
{
	__u32 i;

	for (i = 0; i < seen->nr; i++) {
		if (seen->named[i].dev == dev && seen->named[i].ino == ino &&
		    !memcmp(seen->named[i].id, probe_pin.id, sizeof(probe_pin.id)))
			return true;
	}
	return false;
}

/* Only a name that upatch_probe_link_pin() writes is such a pin. */
static void pins_of_links_into_files_are_walked(void)
{
	char dir[] = "/tmp/shirudo-unit-pins-XXXXXX";
	static const char * const entries[] = {
		"uprobe_link_" PROBE_ID "_fc00_240638",
		"uprobe_link_" PROBE_ID "_0_ffffffffffffffff",
		"uprobe_link_" PROBE_ID "_fc00_0240638",
		"uprobe_link_" PROBE_ID "_FC00_240638",
		"uprobe_link_" PROBE_ID "_fc00_",
		"uprobe_link_" PROBE_ID "_fc00",
		"uprobe_link_" PROBE_ID "__240638",
		"uprobe_link_" PROBE_ID "_fc00_240638_1",
		"uprobe_link_" PROBE_ID "_fc00_10000000000000000",
		"uprobe_link_a8c5116412172a5579b8dd0a418c96e_fc00_240638",
		"uprobe_link_A8C5116412172A5579B8DD0A418C96EE_fc00_240638",
		"uprobe_link_" PROBE_ID "0_fc00_240638",
		"uprobe_link_", "uprobe_prog_0", "link_0",
	};
	struct probe_pins_seen seen = {};
	size_t i;

	ASSERT_TRUE(mkdtemp(dir));
	for (i = 0; i < ARRAY_SIZE(entries); i++)
		make_entry(dir, entries[i]);
	read_entries_of(dir, -1);
	EXPECT_EQ(upatch_each_probe_link("shirudo-unit-pins", note_probe_pin, &seen), 0);
	read_entries_of_no_dir();
	EXPECT_UEQ(seen.nr, 2);
	EXPECT_TRUE(probe_pin_seen(&seen, 0xfc00, 0x240638));
	EXPECT_TRUE(probe_pin_seen(&seen, 0, UINT64_MAX));
	for (i = 0; i < ARRAY_SIZE(entries); i++)
		drop_entry(dir, entries[i]);
	ASSERT_EQ(rmdir(dir), 0);
}

static const struct unit_case cases[] = {
	UNIT_CASE(names_are_parsed_strictly),
	UNIT_CASE(lowest_index_is_kept_in_any_order),
	UNIT_CASE(loaded_needs_the_first_link_or_a_program),
	UNIT_CASE(complete_means_every_link),
	UNIT_CASE(absent_upatch_has_no_pins),
	UNIT_CASE(a_device_program_pin_is_named_for_its_kind),
	UNIT_CASE(the_first_device_program_pin_is_the_one_noted),
	UNIT_CASE(an_unpinned_device_program_does_not_open),
	UNIT_CASE(link_pins_read_back_as_links),
	UNIT_CASE(payload_of_absent_upatch_is_enoent),
	UNIT_CASE(the_uprobe_path_reads_back_as_a_string),
	UNIT_CASE(a_uprobe_path_with_a_nul_is_refused),
	UNIT_CASE(a_uprobe_path_the_buffer_cannot_hold_is_refused),
	UNIT_CASE(a_upatch_without_a_uprobe_has_no_path),
	UNIT_CASE(no_pin_directory_is_no_upatch),
	UNIT_CASE(pin_entries_are_walked),
	UNIT_CASE(pinned_upatches_are_walked_by_name),
	UNIT_CASE(a_failed_readdir_is_an_error),
	UNIT_CASE(a_failed_read_leaves_no_pins),
	UNIT_CASE(a_program_that_goes_into_files_has_a_pin_of_its_own),
	UNIT_CASE(the_pin_of_a_link_into_a_file_names_the_link_and_the_file),
	UNIT_CASE(pins_of_links_into_files_are_walked),
	{}
};

UNIT_SUITE(upatch_pins, cases);

// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "attach.h"
#include "crypto.h"
#include "elf_test.h"
#include "json.h"
#include "paths.h"
#include "unit.h"
#include "upatch.h"
#include "upatch_verify.h"

#define CORPUS "fuzz/corpus/upatch/"

/* make -C testing runs from testing/, and by hand from the top of the tree. */
static __u8 *read_corpus(const char *name, size_t *len)
{
	static __u8 buf[1 << 16];
	char path[PATH_MAX];
	FILE *f;

	ASSERT_TRUE(strsprintf(path, sizeof(path), CORPUS "%s", name) > 0);
	f = fopen(path, "r");
	if (!f) {
		ASSERT_TRUE(strsprintf(path, sizeof(path), "testing/" CORPUS "%s", name) > 0);
		f = fopen(path, "r");
	}
	ASSERT_TRUE(f);
	*len = fread(buf, 1, sizeof(buf), f);
	fclose(f);
	return buf;
}

static __u8 *read_fixture(size_t *len)
{
	return read_corpus("xdp", len);
}

static int memfd_of(const __u8 *buf, size_t len)
{
	char path[] = "/tmp/shirudo-unit-verify-XXXXXX";
	int fd = mkstemp(path);

	ASSERT_TRUE(fd >= 0);
	unlink(path);
	ASSERT_EQ(write(fd, buf, len), (ssize_t)len);
	return fd;
}

static void payload_of_fixture(const __u8 *buf, size_t len,
			       __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	int fd = memfd_of(buf, len);
	struct upatch u;

	ASSERT_EQ(upatch_open_fd(fd, &u), 0);
	close(fd);
	memcpy(payload, u.hdr.payload_sha256, UPATCH_PAYLOAD_HASH_LEN);
	upatch_close(&u);
}

static void open_fixture(struct upatch *u)
{
	size_t len = 0;
	const __u8 *buf = read_fixture(&len);
	int fd = memfd_of(buf, len);

	ASSERT_EQ(upatch_open_fd(fd, u), 0);
	close(fd);
}

static void the_payload_digest_hashes_the_loader_then_the_data(void)
{
	__u8 want[UPATCH_PAYLOAD_HASH_LEN], got[UPATCH_PAYLOAD_HASH_LEN];
	static __u8 cat[1 << 16];
	size_t loader_len;
	struct upatch u;

	open_fixture(&u);
	loader_len = u.hdr.loader_insns_len;
	ASSERT_TRUE(u.hdr.data_len > 0);
	ASSERT_TRUE(loader_len + u.hdr.data_len <= sizeof(cat));
	memcpy(cat, upatch_loader(&u), loader_len);
	memcpy(cat + loader_len, upatch_data(&u), u.hdr.data_len);
	ASSERT_EQ(sha256_buffer(cat, loader_len + u.hdr.data_len, want), 0);
	ASSERT_EQ(upatch_payload_digest(&u, got), 0);
	EXPECT_MEMEQ(got, want, sizeof(got));
	EXPECT_MEMEQ(got, u.hdr.payload_sha256, sizeof(got));
	upatch_close(&u);
}

static void a_payload_without_data_hashes_the_loader_alone(void)
{
	__u8 want[UPATCH_PAYLOAD_HASH_LEN], got[UPATCH_PAYLOAD_HASH_LEN];
	struct upatch u;

	open_fixture(&u);
	u.hdr.data_len = 0;
	ASSERT_TRUE(!upatch_data(&u));
	ASSERT_EQ(sha256_buffer(upatch_loader(&u), u.hdr.loader_insns_len,
				want), 0);
	ASSERT_EQ(upatch_payload_digest(&u, got), 0);
	EXPECT_MEMEQ(got, want, sizeof(got));
	upatch_close(&u);
}

static void the_loaded_bytes_verify(void)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	size_t len = 0;
	const __u8 *buf = read_fixture(&len);
	struct upatch u;
	int fd;

	payload_of_fixture(buf, len, payload);
	fd = memfd_of(buf, len);
	ASSERT_EQ(upatch_verify_fd(fd, payload, &u), 0);
	close(fd);
	upatch_close(&u);
}

static void another_payload_is_stale(void)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	size_t len = 0;
	const __u8 *buf = read_fixture(&len);
	struct upatch u;
	int fd;

	payload_of_fixture(buf, len, payload);
	payload[0] ^= 1;
	fd = memfd_of(buf, len);
	EXPECT_EQ(upatch_verify_fd(fd, payload, &u), -ESTALE);
	close(fd);
}

static void changed_data_under_an_intact_header_is_stale(void)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN], copy[1 << 16];
	size_t len = 0, off;
	const __u8 *buf = read_fixture(&len);
	struct upatch u;
	int fd;

	payload_of_fixture(buf, len, payload);
	fd = memfd_of(buf, len);
	ASSERT_EQ(upatch_open_fd(fd, &u), 0);
	close(fd);
	off = u.hdr.data_off;
	ASSERT_TRUE(u.hdr.data_len > 0);
	upatch_close(&u);
	memcpy(copy, buf, len);
	copy[off] ^= 1;
	fd = memfd_of(copy, len);
	EXPECT_EQ(upatch_verify_fd(fd, payload, &u), -ESTALE);
	close(fd);
}

static void a_truncated_file_is_stale(void)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN] = {};
	size_t len = 0;
	const __u8 *buf = read_fixture(&len);
	struct upatch u;
	int fd;

	fd = memfd_of(buf, 64);
	EXPECT_EQ(upatch_verify_fd(fd, payload, &u), -ESTALE);
	close(fd);
}

static void a_missing_archive_is_stale(void)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN] = {};
	struct upatch u;

	EXPECT_EQ(upatch_archive_verify("shirudo-unit-no-such-upatch",
					payload, &u), -ESTALE);
}

static void links_of_a_missing_archive_are_stale(void)
{
	EXPECT_EQ(upatch_links_complete("shirudo-unit-no-such-upatch",
					"/nonexistent/shirudo-unit.upatch"),
		  -ESTALE);
}

static void specs_of_a_missing_archive_are_stale(void)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN] = {};
	struct prog_spec *specs = NULL;
	struct upatch u;

	EXPECT_EQ(upatch_archive_specs("shirudo-unit-no-such-upatch", payload,
				       &u, &specs), -ESTALE);
	EXPECT_TRUE(!specs);
}

static void a_name_that_holds_nothing_is_not_loaded(void)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN] = {};

	EXPECT_EQ(upatch_loaded_as("shirudo-unit-no-such-upatch",
				   UPATCH_TYPE_SIGNED_BPF, payload), 0);
	EXPECT_EQ(upatch_loaded_as("shirudo-unit-no-such-upatch",
				   UPATCH_TYPE_JAVA, payload), 0);
}

static void a_name_without_an_archive_is_not_archived(void)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN] = {};

	EXPECT_EQ(upatch_archived_as("shirudo-unit-no-such-upatch", payload),
		  0);
}

static void pins_that_cannot_be_read_are_an_error(void)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN] = {};
	char name[PATH_MAX];

	memset(name, 'a', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	EXPECT_EQ(upatch_loaded_as(name, UPATCH_TYPE_SIGNED_BPF, payload),
		  -ENAMETOOLONG);
}

/* The archive directory, on a /var/lib only this case sees. */
static void use_archives(void)
{
	if (geteuid())
		unit_skip("needs root for a private mount over /var/lib");
	if (unshare(CLONE_NEWNS))
		unit_skip("cannot make a mount namespace");
	ASSERT_EQ(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), 0);
	ASSERT_EQ(mount("tmpfs", "/var/lib", "tmpfs", 0, NULL), 0);
	ASSERT_EQ(mkdir(VAR_LIB, 0700), 0);
	ASSERT_EQ(mkdir(UPATCHES_DIR, 0700), 0);
}

static void archive_corpus(const char *corpus, const char *name)
{
	char path[PATH_MAX];
	const __u8 *buf;
	size_t len = 0;
	int fd;

	buf = read_corpus(corpus, &len);
	ASSERT_TRUE(strsprintf(path, sizeof(path), UPATCHES_DIR "/%s.upatch", name) > 0);
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write(fd, buf, len), (ssize_t)len);
	close(fd);
}

static void an_archive_says_whether_it_has_an_attach_script(void)
{
	use_archives();
	archive_corpus("attach-script", "scripted");
	archive_corpus("java", "plain");

	EXPECT_TRUE(upatch_archive_scripted("scripted"));
	EXPECT_TRUE(!upatch_archive_scripted("plain"));
}

static void an_archive_that_does_not_open_has_no_attach_script(void)
{
	use_archives();
	ASSERT_EQ(mkdir(UPATCHES_DIR "/cut.upatch", 0700), 0);

	EXPECT_TRUE(!upatch_archive_scripted("cut"));
	EXPECT_TRUE(!upatch_archive_scripted("shirudo-unit-no-such-upatch"));
}

static int never(const char *name, void *ctx)
{
	return 1;
}

static void nothing_pinned_checks_clean(void)
{
	struct upatch_checks c = { .changed = never, .lost = never };

	if (access(BPFFS_UPATCHES_DIR, F_OK) == 0)
		unit_skip("upatches are pinned on this host");
	upatch_checks_run(NULL, &c);
	EXPECT_EQ(c.nr_changed + c.nr_lost + c.nr_uncovered, 0);
	EXPECT_EQ(c.check_err, 0);
	EXPECT_EQ(c.coverage_err, 0);
}

static void an_upatch_that_is_not_pinned_has_no_device_pins(void)
{
	const struct prog_spec specs[] = {
		{ .kind = UPATCH_ATTACH_XDP },
		{ .kind = UPATCH_ATTACH_RAW_TRACEPOINT },
	};
	struct attach_pins pins = { .nr_links = 7 };
	__u32 next = 9;

	if (access(BPFFS_UPATCHES_DIR, F_OK) == 0)
		unit_skip("upatches are pinned on this host");
	EXPECT_TRUE(upatch_device_pins("unit-not-loaded", specs, 2, &pins,
				       &next) < 0);
	EXPECT_UEQ(pins.nr_links, 0);
	EXPECT_TRUE(!pins.links);
	EXPECT_UEQ(next, 0);
	attach_pins_free(&pins);
}

static void each_link_state_has_its_word(void)
{
	EXPECT_STREQ(upatch_link_state_name(UPATCH_LINK_ATTACHED), "attached");
	EXPECT_STREQ(upatch_link_state_name(UPATCH_LINK_PENDING), "pending");
	EXPECT_STREQ(upatch_link_state_name(UPATCH_LINK_REFUSED), "refused");
	EXPECT_STREQ(upatch_link_state_name(UPATCH_LINK_SKIPPED), "skipped");
	EXPECT_STREQ(upatch_link_state_name(UPATCH_LINK_UNPLANNED), "unplanned");
	EXPECT_STREQ(upatch_link_state_name(UPATCH_LINK_AWAY), "away");
}

static void expect_no_rows(const struct upatch_link_table *table)
{
	EXPECT_UEQ(table->nr, 0);
	EXPECT_TRUE(!table->rows);
}

/* The strings a walk hands over are gone when it returns. */
static void a_link_table_keeps_copies_of_its_rows(void)
{
	char upatch[] = "fw", program[] = "fw_in", section[] = "tcx/ingress";
	char device[] = "bond0", reason[] = "its chain is full";
	struct upatch_device_link link = {
		.upatch = upatch, .program = program, .section = section,
		.ifindex = 2, .device = device,
		.state = UPATCH_LINK_REFUSED, .reason = reason,
	};
	struct upatch_link_table table = {};
	__u32 i;

	for (i = 0; i < 40; i++) {
		link.ifindex = i + 1;
		link.position = i;
		ASSERT_EQ(upatch_link_table_add(&link, &table), 0);
	}
	memset(upatch, 'x', sizeof(upatch) - 1);
	memset(program, 'x', sizeof(program) - 1);
	memset(section, 'x', sizeof(section) - 1);
	memset(device, 'x', sizeof(device) - 1);
	memset(reason, 'x', sizeof(reason) - 1);
	ASSERT_UEQ(table.nr, 40);
	EXPECT_STREQ(table.rows[39].upatch, "fw");
	EXPECT_STREQ(table.rows[39].program, "fw_in");
	EXPECT_STREQ(table.rows[39].section, "tcx/ingress");
	EXPECT_STREQ(table.rows[39].device, "bond0");
	EXPECT_STREQ(table.rows[39].reason, "its chain is full");
	EXPECT_UEQ(table.rows[39].ifindex, 40);
	EXPECT_UEQ(table.rows[39].position, 39);
	EXPECT_EQ(table.rows[0].state, UPATCH_LINK_REFUSED);

	link = (struct upatch_device_link){
		.upatch = upatch, .program = program, .section = section,
		.ifindex = 9, .state = UPATCH_LINK_AWAY,
	};
	ASSERT_EQ(upatch_link_table_add(&link, &table), 0);
	EXPECT_TRUE(!table.rows[40].device);
	EXPECT_TRUE(!table.rows[40].reason);
	upatch_link_table_free(&table);
	expect_no_rows(&table);
}

static void a_link_row_is_written_with_null_for_what_it_lacks(void)
{
	const struct upatch_device_link attached = {
		.upatch = "fw", .program = "fw_in", .section = "tcx/ingress",
		.ifindex = 2, .device = "bond0",
		.state = UPATCH_LINK_ATTACHED, .position = 3,
	};
	const struct upatch_device_link away = {
		.upatch = "fw", .program = "fw_x", .section = "xdp.frags",
		.ifindex = 30000, .state = UPATCH_LINK_AWAY,
	};
	const struct upatch_device_link skipped = {
		.upatch = "fw", .program = "fw_x", .section = "xdp",
		.ifindex = 4, .device = "br\3770",
		.state = UPATCH_LINK_SKIPPED, .reason = "no native XDP",
	};
	char buf[1024];
	struct json_emit e = { .buf = buf, .cap = sizeof(buf) };

	json_arr_open_value(&e);
	upatch_link_emit_json(&e, &attached, true);
	upatch_link_emit_json(&e, &away, false);
	upatch_link_emit_json(&e, &skipped, false);
	json_arr_close(&e);
	ASSERT_EQ(e.err, 0);
	EXPECT_STREQ(buf,
		     "[{\"upatch\":\"fw\",\"program\":\"fw_in\","
		     "\"section\":\"tcx/ingress\",\"ifindex\":2,"
		     "\"device\":\"bond0\",\"state\":\"attached\","
		     "\"position\":3,\"reason\":null},"
		     "{\"program\":\"fw_x\",\"section\":\"xdp.frags\","
		     "\"ifindex\":30000,\"device\":null,\"state\":\"away\","
		     "\"position\":null,\"reason\":null},"
		     "{\"program\":\"fw_x\",\"section\":\"xdp\",\"ifindex\":4,"
		     "\"device\":\"br\\ufffd0\",\"state\":\"skipped\","
		     "\"position\":null,\"reason\":\"no native XDP\"}]");
}

static void a_link_table_is_one_document_that_counts_its_rows(void)
{
	static const enum upatch_link_state states[] = {
		UPATCH_LINK_ATTACHED, UPATCH_LINK_PENDING, UPATCH_LINK_REFUSED,
		UPATCH_LINK_SKIPPED, UPATCH_LINK_UNPLANNED, UPATCH_LINK_AWAY,
	};
	struct upatch_device_link link = {
		.upatch = "fw", .program = "fw_in", .section = "tcx/ingress",
	};
	struct upatch_link_table table = {};
	__u64 attached = 9, missing = 9;
	struct json_emit e;
	char buf[2048];
	__u32 i;

	e = (struct json_emit){ .buf = buf, .cap = sizeof(buf) };
	upatch_link_table_emit(&e, &table, &attached, &missing);
	ASSERT_EQ(e.err, 0);
	EXPECT_STREQ(buf, "{\"schema\":\"shirudo.attach/1\",\"links\":[]}");
	EXPECT_UEQ(attached, 0);
	EXPECT_UEQ(missing, 0);

	for (i = 0; i < ARRAY_SIZE(states); i++) {
		link.ifindex = i + 1;
		link.state = states[i];
		ASSERT_EQ(upatch_link_table_add(&link, &table), 0);
	}
	e = (struct json_emit){ .buf = buf, .cap = sizeof(buf) };
	upatch_link_table_emit(&e, &table, &attached, &missing);
	upatch_link_table_free(&table);
	ASSERT_EQ(e.err, 0);
	EXPECT_UEQ(attached, 3);
	EXPECT_UEQ(missing, 3);
	EXPECT_TRUE(str_has_prefix(buf,
				   "{\"schema\":\"shirudo.attach/1\",\"links\":["
				   "{\"upatch\":\"fw\",\"program\":\"fw_in\","
				   "\"section\":\"tcx/ingress\",\"ifindex\":1,"
				   "\"device\":null,\"state\":\"attached\","
				   "\"position\":null,\"reason\":null},"
				   "{\"upatch\":\"fw\","));
	EXPECT_TRUE(name_has_suffix(buf, e.len,
				    "\"ifindex\":6,\"device\":null,"
				    "\"state\":\"away\",\"position\":null,"
				    "\"reason\":null}]}"));
}

#define LIBSSL_BUILD	"9512711d8b820c749301e4109ee03871a32a8404"

static void a_link_into_a_file_is_written_with_its_file_in_place_of_a_device(void)
{
	const struct upatch_device_link attached = {
		.upatch = "tls", .program = "on_call", .section = "uprobe",
		.state = UPATCH_LINK_ATTACHED, .in_file = true,
		.file = "/usr/lib/libssl.so.3", .build_id = LIBSSL_BUILD,
		.offset = 0x35920, .cookie = (1ULL << 53) - 1,
	};
	const struct upatch_device_link unplanned = {
		.upatch = "tls", .state = UPATCH_LINK_UNPLANNED,
		.reason = "not in the plan", .in_file = true, .offset = 64,
	};
	char buf[1024];
	struct json_emit e = { .buf = buf, .cap = sizeof(buf) };

	json_arr_open_value(&e);
	upatch_link_emit_json(&e, &attached, true);
	upatch_link_emit_json(&e, &unplanned, false);
	json_arr_close(&e);
	ASSERT_EQ(e.err, 0);
	EXPECT_STREQ(buf,
		     "[{\"upatch\":\"tls\",\"program\":\"on_call\","
		     "\"section\":\"uprobe\",\"file\":\"/usr/lib/libssl.so.3\","
		     "\"build_id\":\"" LIBSSL_BUILD "\",\"offset\":219424,"
		     "\"cookie\":9007199254740991,\"state\":\"attached\","
		     "\"reason\":null},"
		     "{\"program\":null,\"section\":null,\"file\":null,"
		     "\"build_id\":null,\"offset\":64,\"cookie\":0,"
		     "\"state\":\"unplanned\",\"reason\":\"not in the plan\"}]");
}

/*
 * A plan names a link for each build it knows, and a node has one of them.
 * A link its plan skips in a file of its build is one the node lacks.
 */
static void a_link_table_leaves_out_the_links_a_plan_skips_for_want_of_a_file(void)
{
	char file[] = "/usr/lib/libssl.so.3", build_id[] = LIBSSL_BUILD;
	struct upatch_device_link link = {
		.upatch = "tls", .program = "on_call", .section = "uprobe",
		.in_file = true, .file = file, .build_id = build_id,
		.state = UPATCH_LINK_ATTACHED,
	};
	const struct upatch_device_link device = {
		.upatch = "fw", .program = "fw_in", .section = "xdp",
		.ifindex = 2, .state = UPATCH_LINK_ATTACHED,
	};
	struct upatch_link_table table = {};
	__u64 attached = 9, missing = 9;
	struct json_emit e;
	char buf[2048];

	ASSERT_EQ(upatch_link_table_add(&device, &table), 0);
	link.state = UPATCH_LINK_SKIPPED;
	link.reason = "its file is of another build";
	link.no_file = true;
	ASSERT_EQ(upatch_link_table_add(&link, &table), 0);
	EXPECT_UEQ(upatch_link_table_count(&table, false), 1);
	EXPECT_UEQ(upatch_link_table_count(&table, true), 1);
	e = (struct json_emit){ .buf = buf, .cap = sizeof(buf) };
	upatch_link_table_emit(&e, &table, &attached, &missing);
	ASSERT_EQ(e.err, 0);
	EXPECT_FALSE(str_contains(buf, "uprobe_links"));
	EXPECT_UEQ(attached, 1);
	EXPECT_UEQ(missing, 0);

	link.reason = "refused by the kernel";
	link.no_file = false;
	link.offset = 32;
	ASSERT_EQ(upatch_link_table_add(&link, &table), 0);
	e = (struct json_emit){ .buf = buf, .cap = sizeof(buf) };
	upatch_link_table_emit(&e, &table, &attached, &missing);
	ASSERT_EQ(e.err, 0);
	EXPECT_UEQ(attached, 1);
	EXPECT_UEQ(missing, 1);
	EXPECT_TRUE(name_has_suffix(buf, e.len,
				    "\"offset\":32,\"cookie\":0,\"state\":\"skipped\","
				    "\"reason\":\"refused by the kernel\"}]}"));

	link.state = UPATCH_LINK_ATTACHED;
	link.reason = NULL;
	link.offset = 0;
	ASSERT_EQ(upatch_link_table_add(&link, &table), 0);
	link.state = UPATCH_LINK_PENDING;
	link.reason = "not attached";
	link.offset = 64;
	ASSERT_EQ(upatch_link_table_add(&link, &table), 0);
	memset(file, 'x', sizeof(file) - 1);
	memset(build_id, 'x', sizeof(build_id) - 1);
	EXPECT_STREQ(table.rows[3].file, "/usr/lib/libssl.so.3");
	EXPECT_STREQ(table.rows[3].build_id, LIBSSL_BUILD);
	e = (struct json_emit){ .buf = buf, .cap = sizeof(buf) };
	upatch_link_table_emit(&e, &table, &attached, &missing);
	upatch_link_table_free(&table);
	ASSERT_EQ(e.err, 0);
	EXPECT_UEQ(attached, 2);
	EXPECT_UEQ(missing, 2);
	EXPECT_TRUE(name_has_suffix(buf, e.len,
				    "\"reason\":\"refused by the kernel\"},"
				    "{\"upatch\":\"tls\",\"program\":\"on_call\","
				    "\"section\":\"uprobe\","
				    "\"file\":\"/usr/lib/libssl.so.3\","
				    "\"build_id\":\"" LIBSSL_BUILD "\",\"offset\":0,"
				    "\"cookie\":0,\"state\":\"attached\","
				    "\"reason\":null},"
				    "{\"upatch\":\"tls\",\"program\":\"on_call\","
				    "\"section\":\"uprobe\","
				    "\"file\":\"/usr/lib/libssl.so.3\","
				    "\"build_id\":\"" LIBSSL_BUILD "\",\"offset\":64,"
				    "\"cookie\":0,\"state\":\"pending\","
				    "\"reason\":\"not attached\"}]}"));
}

static void the_links_of_what_is_not_loaded_are_not_read(void)
{
	struct upatch_link_table table = { .nr = 3 };

	if (access(BPFFS_UPATCHES_DIR, F_OK) == 0)
		unit_skip("upatches are pinned on this host");
	EXPECT_TRUE(upatch_device_links("unit-not-loaded", &table) < 0);
	EXPECT_UEQ(table.nr, 0);
	upatch_link_table_free(&table);
}

/*
 * A file under dir with a policy label of the bits, or without one for 0:
 * an empty file, or with elf the one elf_test_write() makes.
 */
static void labeled_file(const char *dir, const char *name, __u64 bits, bool elf)
{
	char path[PATH_MAX];
	int fd;

	ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/%s", dir, name) > 0);
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	if (elf)
		elf_test_write(fd);
	if (bits)
		ASSERT_EQ(fsetxattr(fd, XATTR_POLICY, &bits, sizeof(bits), 0), 0);
	close(fd);
}

static void drop_labeled(const char *dir)
{
	static const char *const names[] = { "a-server", "b-worker-1", "b-worker-2" };
	char path[PATH_MAX];
	size_t i;

	for (i = 0; i < ARRAY_SIZE(names); i++) {
		ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/%s", dir, names[i]) > 0);
		ASSERT_EQ(unlink(path), 0);
	}
	ASSERT_EQ(rmdir(dir), 0);
}

/* A directory under /tmp for labeled files; skips where none can be labeled. */
static void labeled_dir(char *dir)
{
	__u64 bits = 0;

	if (geteuid())
		unit_skip("needs root to set a security xattr");
	ASSERT_TRUE(mkdtemp(dir));
	if (setxattr(dir, XATTR_POLICY, &bits, sizeof(bits), 0)) {
		ASSERT_EQ(rmdir(dir), 0);
		unit_skip("the scratch file system takes no security xattr");
	}
}

static void label_of(struct attach_label *label, const char *dir,
		     const char *name, __u64 bit)
{
	ASSERT_TRUE(strsprintf(label->path, sizeof(label->path), "%s/%s", dir, name) > 0);
	label->bit = bit;
}

/* The labels of a plan are in the order of their paths, as its reader leaves them. */
static void the_files_a_plan_labels_lack_the_bits_their_labels_do_not_hold(void)
{
	char dir[] = "/tmp/shirudo-unit-labels-XXXXXX";
	struct attach_label labels[5];
	struct attach_plan plan = { .labels = labels };
	__u32 lacking = 7;

	labeled_dir(dir);
	labeled_file(dir, "a-server", 0x1, false);
	labeled_file(dir, "b-worker-1", 0x2, false);
	labeled_file(dir, "b-worker-2", 0, false);

	ASSERT_EQ(upatch_labels_lacking(&plan, &lacking), 0);
	EXPECT_UEQ(lacking, 0);

	label_of(&labels[0], dir, "a-server", 0x1);
	label_of(&labels[1], dir, "absent", 0x8);
	label_of(&labels[2], dir, "absent/b-*", 0x8);
	plan.nr_labels = 3;
	ASSERT_EQ(upatch_labels_lacking(&plan, &lacking), 0);
	EXPECT_UEQ(lacking, 0);

	/* One file that lacks one of the two bits of its path is one file. */
	label_of(&labels[1], dir, "a-server", 0x4);
	label_of(&labels[2], dir, "a-server", 0x10);
	label_of(&labels[3], dir, "b-worker-*", 0x2);
	plan.nr_labels = 4;
	ASSERT_EQ(upatch_labels_lacking(&plan, &lacking), 0);
	EXPECT_UEQ(lacking, 2);
	drop_labeled(dir);
}

static void a_label_of_one_build_counts_the_files_of_that_build_alone(void)
{
	char dir[] = "/tmp/shirudo-unit-labels-XXXXXX";
	struct attach_label labels[3] = {};
	struct attach_plan plan = { .labels = labels, .nr_labels = 3 };
	__u32 lacking = 7;

	labeled_dir(dir);
	labeled_file(dir, "a-server", 0, true);
	labeled_file(dir, "b-worker-1", 0x2, true);
	labeled_file(dir, "b-worker-2", 0, false);

	/* Another build than the file's, the file's, and each file a pattern matches. */
	label_of(&labels[0], dir, "a-server", 0x1);
	labels[0].build_id[0] = 0xab;
	labels[0].build_id_len = 1;
	label_of(&labels[1], dir, "a-server", 0x4);
	memcpy(labels[1].build_id, elf_test_build_id, ELF_TEST_BUILD_ID_LEN);
	labels[1].build_id_len = ELF_TEST_BUILD_ID_LEN;
	label_of(&labels[2], dir, "b-worker-*", 0x8);
	memcpy(labels[2].build_id, elf_test_build_id, ELF_TEST_BUILD_ID_LEN);
	labels[2].build_id_len = ELF_TEST_BUILD_ID_LEN;
	ASSERT_EQ(upatch_labels_lacking(&plan, &lacking), 0);
	EXPECT_UEQ(lacking, 2);

	plan.nr_labels = 1;
	ASSERT_EQ(upatch_labels_lacking(&plan, &lacking), 0);
	EXPECT_UEQ(lacking, 0);
	drop_labeled(dir);
}

static const struct unit_case cases[] = {
	UNIT_CASE(the_payload_digest_hashes_the_loader_then_the_data),
	UNIT_CASE(a_payload_without_data_hashes_the_loader_alone),
	UNIT_CASE(the_loaded_bytes_verify),
	UNIT_CASE(another_payload_is_stale),
	UNIT_CASE(changed_data_under_an_intact_header_is_stale),
	UNIT_CASE(a_truncated_file_is_stale),
	UNIT_CASE(a_missing_archive_is_stale),
	UNIT_CASE(links_of_a_missing_archive_are_stale),
	UNIT_CASE(specs_of_a_missing_archive_are_stale),
	UNIT_CASE(a_name_that_holds_nothing_is_not_loaded),
	UNIT_CASE(a_name_without_an_archive_is_not_archived),
	UNIT_CASE(pins_that_cannot_be_read_are_an_error),
	UNIT_CASE(an_archive_says_whether_it_has_an_attach_script),
	UNIT_CASE(an_archive_that_does_not_open_has_no_attach_script),
	UNIT_CASE(nothing_pinned_checks_clean),
	UNIT_CASE(an_upatch_that_is_not_pinned_has_no_device_pins),
	UNIT_CASE(each_link_state_has_its_word),
	UNIT_CASE(a_link_table_keeps_copies_of_its_rows),
	UNIT_CASE(a_link_row_is_written_with_null_for_what_it_lacks),
	UNIT_CASE(a_link_table_is_one_document_that_counts_its_rows),
	UNIT_CASE(a_link_into_a_file_is_written_with_its_file_in_place_of_a_device),
	UNIT_CASE(a_link_table_leaves_out_the_links_a_plan_skips_for_want_of_a_file),
	UNIT_CASE(the_links_of_what_is_not_loaded_are_not_read),
	UNIT_CASE(the_files_a_plan_labels_lack_the_bits_their_labels_do_not_hold),
	UNIT_CASE(a_label_of_one_build_counts_the_files_of_that_build_alone),
	{}
};

UNIT_SUITE(upatch_verify, cases);

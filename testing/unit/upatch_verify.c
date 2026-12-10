// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "attach.h"
#include "crypto.h"
#include "paths.h"
#include "tcx.h"
#include "unit.h"
#include "upatch.h"
#include "upatch_verify.h"

#define FIXTURE "fuzz/corpus/upatch/xdp"
/* Two tcx programs: tcx_in with three orders and tcx_out with one. */
#define ORDER_FIXTURE "fuzz/corpus/upatch/tcx-order"

/* make -C testing runs from testing/, and by hand from the top of the tree. */
static __u8 *read_file(const char *path, const char *from_top, size_t *len)
{
	static __u8 buf[1 << 16];
	FILE *f = fopen(path, "r");

	if (!f)
		f = fopen(from_top, "r");
	ASSERT_TRUE(f);
	*len = fread(buf, 1, sizeof(buf), f);
	fclose(f);
	return buf;
}

static __u8 *read_fixture(size_t *len)
{
	return read_file(FIXTURE, "testing/" FIXTURE, len);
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

static void rule_is(const struct tcx_rule *rule, __u32 program, bool before,
		    const char *other)
{
	EXPECT_STREQ(rule->of.upatch, "tcx-order");
	EXPECT_UEQ(rule->of.program, program);
	EXPECT_EQ(rule->before, before);
	EXPECT_STREQ(rule->other, other);
}

static void the_tcx_programs_and_orders_of_a_upatch_join_the_members(void)
{
	struct tcx_members members = {};
	struct prog_spec *specs;
	const void *attach;
	size_t len = 0;
	const __u8 *buf;
	struct upatch u;
	__u32 attach_len;
	int fd;

	buf = read_file(ORDER_FIXTURE, "testing/" ORDER_FIXTURE, &len);
	fd = memfd_of(buf, len);
	ASSERT_EQ(upatch_open_fd(fd, &u), 0);
	close(fd);
	attach = upatch_signed_attach(&u, &attach_len);
	ASSERT_TRUE(attach);
	ASSERT_EQ(prog_specs_parse(attach, attach_len, u.hdr.nr_maps,
				   u.hdr.nr_progs, &specs), 0);

	ASSERT_EQ(upatch_tcx_orders(&members, "tcx-order", &u, specs), 0);
	ASSERT_UEQ(members.nr_programs, 2);
	EXPECT_STREQ(members.programs[0].node.upatch, "tcx-order");
	EXPECT_UEQ(members.programs[0].node.program, 0);
	EXPECT_EQ(members.programs[0].type, BPF_TCX_INGRESS);
	EXPECT_UEQ(members.programs[1].node.program, 1);
	EXPECT_EQ(members.programs[1].type, BPF_TCX_EGRESS);
	ASSERT_UEQ(members.nr_rules, 4);
	rule_is(&members.rules[0], 0, false, "a.b-c_d");
	rule_is(&members.rules[1], 0, false, "decap");
	rule_is(&members.rules[2], 0, true, "observe");
	rule_is(&members.rules[3], 1, true, "decap");
	EXPECT_EQ(tcx_members_order(&members), 0);

	tcx_members_free(&members);
	prog_specs_free(specs, u.hdr.nr_progs);
	upatch_close(&u);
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
	UNIT_CASE(nothing_pinned_checks_clean),
	UNIT_CASE(an_upatch_that_is_not_pinned_has_no_device_pins),
	UNIT_CASE(the_tcx_programs_and_orders_of_a_upatch_join_the_members),
	{}
};

UNIT_SUITE(upatch_verify, cases);

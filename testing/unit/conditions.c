// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "conditions.h"
#include "unit.h"

static const struct condition *condition_of(const struct conditions_input *in,
					    struct condition *c, const char *type)
{
	size_t n = conditions(in, c, CONDITIONS_MAX), i;

	for (i = 0; i < n; i++)
		if (!strcmp(c[i].type, type))
			return &c[i];
	return NULL;
}

static const struct condition *upatches_measured(const struct conditions_input *in,
						 struct condition *c)
{
	return condition_of(in, c, "UpatchesMeasured");
}

static void a_changed_archive_is_tampered(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.archives_changed = 1,
		.archives_changed_detail = "fix",
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = upatches_measured(&in, c);
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "ALERT");
	EXPECT_TRUE(str_contains(row->detail, "1 archives differ"));
	EXPECT_TRUE(str_contains(row->detail, "fix"));
	EXPECT_STREQ(status_verdict(&in), "tampered");
}

static void a_changed_archive_outranks_a_pin_warning(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.pins_rc = -ENOENT,
		.archives_changed = 2,
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = upatches_measured(&in, c);
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "ALERT");
}

static void a_lost_link_is_tampered(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.pins_rc = -ENOENT,
		.links_lost = 1,
		.links_lost_detail = "fix",
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = upatches_measured(&in, c);
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "ALERT");
	EXPECT_TRUE(str_contains(row->detail, "missing a link or their archive: fix"));
	EXPECT_STREQ(status_verdict(&in), "tampered");
}

static void records_the_register_does_not_vouch_for_are_tampered(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.pins_rc = -EBADMSG,
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = upatches_measured(&in, c);
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "ALERT");
	EXPECT_TRUE(str_contains(row->detail, "do not fold to the measurement register"));
	EXPECT_STREQ(status_verdict(&in), "tampered");
	EXPECT_TRUE(str_contains(status_reason(&in),
				 "do not fold to the measurement register"));
}

static void a_check_that_could_not_run_warns(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.checks_rc = -EACCES,
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = upatches_measured(&in, c);
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "WARN");
	EXPECT_TRUE(str_contains(row->detail, "not checked"));
	EXPECT_TRUE(strcmp(status_verdict(&in), "tampered"));
}

static void no_change_leaves_the_condition_alone(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = upatches_measured(&in, c);
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "OK");
	EXPECT_TRUE(strcmp(status_verdict(&in), "tampered"));
}

static void an_uncovered_device_degrades(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.keyring_present = 1,
		.chain_seen = 1,
		.plan_differences = 1,
		.plan_differences_detail = "fw on eth1 (no multi-buffer XDP)",
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = condition_of(&in, c, "PlansApplied");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "WARN");
	EXPECT_TRUE(str_contains(row->detail, "fw on eth1 (no multi-buffer XDP)"));
	EXPECT_STREQ(status_verdict(&in), "degraded");
	EXPECT_STREQ(status_reason(&in), "an attach plan is not applied");
}

static void a_skipped_link_is_named_without_degrading(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.keyring_present = 1,
		.chain_seen = 1,
		.plan_exceptions = 2,
		.plan_exceptions_detail = "fw on br0 (skipped: no native XDP), fw on eth3 (skipped: refused by its driver)",
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = condition_of(&in, c, "PlansApplied");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "OK");
	EXPECT_STREQ(row->detail,
		     "every attach plan is applied, with exceptions (2): fw on br0 (skipped: no native XDP), fw on eth3 (skipped: refused by its driver)");
	EXPECT_STREQ(status_verdict(&in), "ok");

	in.plan_differences = 1;
	in.plan_differences_detail = "fw on eth1 (not attached)";
	row = condition_of(&in, c, "PlansApplied");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "WARN");
	EXPECT_TRUE(str_contains(row->detail, "fw on eth1 (not attached)"));
	EXPECT_STREQ(status_verdict(&in), "degraded");
}

static void unchecked_coverage_warns_without_degrading(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.keyring_present = 1,
		.chain_seen = 1,
		.plans_rc = -EACCES,
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = condition_of(&in, c, "PlansApplied");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "WARN");
	EXPECT_TRUE(str_contains(row->detail, "not checked"));
	EXPECT_STREQ(status_verdict(&in), "ok");
	in.plans_rc = -EXDEV;
	row = condition_of(&in, c, "PlansApplied");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->detail, "attach plans not checked: "
		     "not in the initial network namespace");
}

static void covered_devices_are_ok(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.keyring_present = 1,
		.chain_seen = 1,
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = condition_of(&in, c, "PlansApplied");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "OK");
	EXPECT_STREQ(status_verdict(&in), "ok");
}

static void a_long_list_is_cut_not_dropped(void)
{
	char names[256];
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.keyring_present = 1,
		.chain_seen = 1,
		.plan_differences = 20,
		.plan_differences_detail = names,
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;
	size_t len;

	memset(names, 'x', sizeof(names) - 1);
	names[sizeof(names) - 1] = '\0';
	memcpy(names, "fw on eth1", strlen("fw on eth1"));
	row = condition_of(&in, c, "PlansApplied");
	ASSERT_TRUE(row);
	len = strlen(row->detail);
	EXPECT_EQ(len, sizeof(row->detail) - 1);
	EXPECT_TRUE(str_contains(row->detail, "fw on eth1"));
	EXPECT_STREQ(row->detail + len - 3, "...");
}

/* Names of two-byte characters, at an offset where the cut would split one. */
static void a_cut_detail_stays_well_formed(void)
{
	char names[256];
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.keyring_present = 1,
		.chain_seen = 1,
		.binaries_uncovered = 9,
		.binaries_uncovered_detail = names,
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;
	size_t len, i, width;
	int shift;

	for (shift = 0; shift < 2; shift++) {
		memset(names, 'x', shift);
		for (i = shift; i + 2 < sizeof(names); i += 2) {
			names[i] = '\xc3';
			names[i + 1] = '\xa9';
		}
		names[i] = '\0';
		row = condition_of(&in, c, "BinariesCovered");
		ASSERT_TRUE(row);
		len = strlen(row->detail);
		ASSERT_TRUE(len >= sizeof(row->detail) - 2);
		EXPECT_STREQ(row->detail + len - 3, "...");
		for (i = 0; i < len; i += width) {
			width = utf8_width(row->detail + i, len - i);
			ASSERT_TRUE(width);
		}
	}
}

static void a_printed_detail_keeps_no_control_byte(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.keyring_present = 1,
		.chain_seen = 1,
		.binaries_uncovered = 1,
		.binaries_uncovered_detail =
			"tls on /srv/lib\033[2J\r.so\xff (no policy label)",
	};
	struct condition c[CONDITIONS_MAX];
	char output[4096] = {};
	int capture, saved;
	ssize_t len;
	size_t n;

	n = conditions(&in, c, CONDITIONS_MAX);
	capture = memfd_create("conditions", MFD_CLOEXEC);
	ASSERT_TRUE(capture >= 0);
	fflush(stdout);
	saved = dup(STDOUT_FILENO);
	ASSERT_TRUE(saved >= 0);
	ASSERT_EQ(dup2(capture, STDOUT_FILENO), STDOUT_FILENO);
	conditions_print(c, n);
	fflush(stdout);
	ASSERT_EQ(dup2(saved, STDOUT_FILENO), STDOUT_FILENO);
	EXPECT_EQ(close(saved), 0);
	ASSERT_EQ(lseek(capture, 0, SEEK_SET), 0);
	len = read(capture, output, sizeof(output) - 1);
	ASSERT_TRUE(len > 0);
	EXPECT_TRUE(str_contains(output,
				 "tls on /srv/lib?[2J?.so? (no policy label)\n"));
	EXPECT_FALSE(memchr(output, '\033', len));
	EXPECT_FALSE(memchr(output, '\r', len));
	EXPECT_EQ(close(capture), 0);
}

static void an_uncovered_file_degrades(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.keyring_present = 1,
		.chain_seen = 1,
		.binaries_uncovered = 1,
		.binaries_uncovered_detail =
			"tls on /usr/lib/libssl.so.3 (replaced by another build)",
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = condition_of(&in, c, "BinariesCovered");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "WARN");
	EXPECT_STREQ(row->detail, "1 files run without their upatch: "
		     "tls on /usr/lib/libssl.so.3 (replaced by another build)");
	EXPECT_STREQ(status_verdict(&in), "degraded");
	EXPECT_STREQ(status_reason(&in),
		     "a file a upatch labels or probes runs without it");
	in.plan_differences = 1;
	EXPECT_TRUE(str_contains(status_reason(&in), "attach plan is not applied"));
}

static void unchecked_file_coverage_warns_without_degrading(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.keyring_present = 1,
		.chain_seen = 1,
		.binaries_coverage_rc = -EACCES,
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = condition_of(&in, c, "BinariesCovered");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "WARN");
	EXPECT_TRUE(str_contains(row->detail, "file coverage not checked: "));
	EXPECT_STREQ(status_verdict(&in), "ok");
	in.binaries_coverage_rc = -ESTALE;
	row = condition_of(&in, c, "BinariesCovered");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->detail, "file coverage not checked: "
		     "an archive differs from the loaded payload");
	in.binaries_coverage_rc = -ENODATA;
	row = condition_of(&in, c, "BinariesCovered");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->detail, "file coverage not checked: "
		     "a load left no record of the files it probes");
}

static void covered_files_are_ok(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.keyring_present = 1,
		.chain_seen = 1,
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = condition_of(&in, c, "BinariesCovered");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "OK");
	EXPECT_STREQ(status_verdict(&in), "ok");
	EXPECT_STREQ(status_reason(&in), "");
}

static void an_incomplete_tree_operation_degrades(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.keyring_present = 1,
		.chain_seen = 1,
		.tree_configured = 1,
		.tree_pending = 1,
		.tree_pending_seq = 9,
		.tree_pending_id = "tls-pqc-kex",
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = condition_of(&in, c, "TreeApplied");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "WARN");
	EXPECT_STREQ(row->detail,
		     "operation 9 for tls-pqc-kex did not complete");
	EXPECT_STREQ(status_verdict(&in), "degraded");
	EXPECT_STREQ(status_reason(&in), "a tree operation did not complete");
	in.tree_pending_id = NULL;
	in.tree_pending_rc = -EINVAL;
	row = condition_of(&in, c, "TreeApplied");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->detail,
		     "an operation did not complete, pending.json unreadable");
	EXPECT_STREQ(status_verdict(&in), "degraded");
	in.binaries_uncovered = 1;
	EXPECT_STREQ(status_reason(&in),
		     "a file a upatch labels or probes runs without it");
}

static void an_unchecked_tree_warns_without_degrading(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.keyring_present = 1,
		.chain_seen = 1,
		.tree_configured = 1,
		.tree_pending_rc = -EACCES,
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = condition_of(&in, c, "TreeApplied");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "WARN");
	EXPECT_TRUE(str_contains(row->detail,
				 "incomplete operations not checked: "));
	EXPECT_STREQ(status_verdict(&in), "ok");
}

static void a_finished_or_absent_tree_is_ok(void)
{
	struct conditions_input in = {
		.reachable = true,
		.parsed = true,
		.lsm_attached = 1,
		.keyring_present = 1,
		.chain_seen = 1,
	};
	struct condition c[CONDITIONS_MAX];
	const struct condition *row;

	row = condition_of(&in, c, "TreeApplied");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "OK");
	EXPECT_STREQ(row->detail, "no upatch tree configured");
	in.tree_configured = 1;
	row = condition_of(&in, c, "TreeApplied");
	ASSERT_TRUE(row);
	EXPECT_STREQ(row->status, "OK");
	EXPECT_STREQ(row->detail, "no operation left incomplete");
	EXPECT_STREQ(status_verdict(&in), "ok");
}

static const struct unit_case cases[] = {
	UNIT_CASE(a_changed_archive_is_tampered),
	UNIT_CASE(a_changed_archive_outranks_a_pin_warning),
	UNIT_CASE(a_lost_link_is_tampered),
	UNIT_CASE(records_the_register_does_not_vouch_for_are_tampered),
	UNIT_CASE(a_check_that_could_not_run_warns),
	UNIT_CASE(no_change_leaves_the_condition_alone),
	UNIT_CASE(an_uncovered_device_degrades),
	UNIT_CASE(a_skipped_link_is_named_without_degrading),
	UNIT_CASE(unchecked_coverage_warns_without_degrading),
	UNIT_CASE(covered_devices_are_ok),
	UNIT_CASE(a_long_list_is_cut_not_dropped),
	UNIT_CASE(a_cut_detail_stays_well_formed),
	UNIT_CASE(a_printed_detail_keeps_no_control_byte),
	UNIT_CASE(an_uncovered_file_degrades),
	UNIT_CASE(unchecked_file_coverage_warns_without_degrading),
	UNIT_CASE(covered_files_are_ok),
	UNIT_CASE(an_incomplete_tree_operation_degrades),
	UNIT_CASE(an_unchecked_tree_warns_without_degrading),
	UNIT_CASE(a_finished_or_absent_tree_is_ok),
	{}
};

UNIT_SUITE(conditions, cases);

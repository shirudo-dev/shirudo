// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "config.h"
#include "unit.h"

static struct unit_tmpdir tmpdir;

/* Load a config file that holds text. */
static void load(struct config *cfg, const char *text)
{
	int fd = open("shirudo.conf", O_WRONLY | O_CREAT | O_TRUNC, 0600);
	FILE *f = fd < 0 ? NULL : fdopen(fd, "w");

	ASSERT_TRUE(f);
	ASSERT_TRUE(fputs(text, f) >= 0);
	ASSERT_EQ(fclose(f), 0);
	ASSERT_EQ(config_load_path(cfg, "shirudo.conf"), 0);
}

static void job_runs_nothing_by_default(void)
{
	struct config cfg __cleanup(config_clear);

	unit_tmpdir_enter(&tmpdir, "config");
	load(&cfg, "");
	EXPECT_TRUE(cfg.job_valid);
	EXPECT_FALSE(cfg.job_enabled);
	EXPECT_FALSE(cfg.job_allow_root);
	EXPECT_UEQ(cfg.job_timeout_max_s, 600);
	EXPECT_UEQ(cfg.job_parallel_max, 4);
	EXPECT_STREQ(cfg.job_dir, "/var/tmp/shirudo-jobs");
	EXPECT_FALSE(job_uid_allowed(&cfg, 1000));
	unlink("shirudo.conf");
	unit_tmpdir_leave(&tmpdir);
}

static void job_settings_are_read(void)
{
	struct config cfg __cleanup(config_clear);

	unit_tmpdir_enter(&tmpdir, "config");
	load(&cfg, "job.enabled = true\n"
		   "job.uids = 1000,2000-2999\n"
		   "job.timeout_max_s = 90\n"
		   "job.output_max = 4096\n"
		   "job.memory_max = 1048576\n"
		   "job.pids_max = 8\n"
		   "job.parallel_max = 2\n"
		   "job.dir = /srv/jobs\n"
		   "job.dir_max = 65536\n");
	EXPECT_TRUE(cfg.job_valid);
	EXPECT_TRUE(cfg.job_enabled);
	EXPECT_UEQ(cfg.job_timeout_max_s, 90);
	EXPECT_UEQ(cfg.job_output_max, 4096);
	EXPECT_UEQ(cfg.job_memory_max, 1048576);
	EXPECT_UEQ(cfg.job_pids_max, 8);
	EXPECT_UEQ(cfg.job_parallel_max, 2);
	EXPECT_STREQ(cfg.job_dir, "/srv/jobs");
	EXPECT_UEQ(cfg.job_dir_max, 65536);
	unlink("shirudo.conf");
	unit_tmpdir_leave(&tmpdir);
}

static void job_uids_name_the_uids_a_job_may_have(void)
{
	struct config cfg __cleanup(config_clear);

	unit_tmpdir_enter(&tmpdir, "config");
	load(&cfg, "job.uids = 1000,2000-2999\n");
	EXPECT_TRUE(job_uid_allowed(&cfg, 1000));
	EXPECT_TRUE(job_uid_allowed(&cfg, 2000));
	EXPECT_TRUE(job_uid_allowed(&cfg, 2999));
	EXPECT_FALSE(job_uid_allowed(&cfg, 1001));
	EXPECT_FALSE(job_uid_allowed(&cfg, 3000));
	unlink("shirudo.conf");
	unit_tmpdir_leave(&tmpdir);
}

static void job_root_needs_allow_root_as_well(void)
{
	struct config cfg __cleanup(config_clear);

	unit_tmpdir_enter(&tmpdir, "config");
	load(&cfg, "job.uids = 0-10\n");
	EXPECT_FALSE(job_uid_allowed(&cfg, 0));
	EXPECT_TRUE(job_uid_allowed(&cfg, 5));
	load(&cfg, "job.uids = 0-10\njob.allow_root = true\n");
	EXPECT_TRUE(job_uid_allowed(&cfg, 0));
	unlink("shirudo.conf");
	unit_tmpdir_leave(&tmpdir);
}

static void job_settings_refuse_what_they_cannot_hold(void)
{
	static const char *const bad[] = {
		"job.enabled = maybe\n",
		"job.uids = 10-5\n",
		"job.uids = abc\n",
		"job.uids = 1,,2\n",
		"job.timeout_max_s = 0\n",
		"job.output_max = -1\n",
		"job.parallel_max = 65\n",
		"job.dir = relative/path\n",
		"job.nonsense = 1\n",
	};
	size_t i;

	unit_tmpdir_enter(&tmpdir, "config");
	for (i = 0; i < ARRAY_SIZE(bad); i++) {
		struct config cfg __cleanup(config_clear);

		load(&cfg, bad[i]);
		EXPECT_FALSE(cfg.job_valid);
	}
	unlink("shirudo.conf");
	unit_tmpdir_leave(&tmpdir);
}

static void job_uids_valid_checks_the_list(void)
{
	EXPECT_TRUE(job_uids_valid(""));
	EXPECT_TRUE(job_uids_valid("5"));
	EXPECT_TRUE(job_uids_valid("1,3-4,9"));
	EXPECT_FALSE(job_uids_valid("5-"));
	EXPECT_FALSE(job_uids_valid("-5"));
	EXPECT_FALSE(job_uids_valid("4294967296"));
}

static const struct unit_case cases[] = {
	UNIT_CASE(job_runs_nothing_by_default),
	UNIT_CASE(job_settings_are_read),
	UNIT_CASE(job_uids_name_the_uids_a_job_may_have),
	UNIT_CASE(job_root_needs_allow_root_as_well),
	UNIT_CASE(job_settings_refuse_what_they_cannot_hold),
	UNIT_CASE(job_uids_valid_checks_the_list),
	{},
};

UNIT_SUITE(config, cases);

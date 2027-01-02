// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * java_agents_sync() on a directory of jars and archives, one of which
 * may not open.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "io.h"
#include "paths.h"
#include "seal.h"
#include "upatch.h"

static int plain_open_read(const char *path);
static int plain_write_file(const char *path, const void *data, size_t len, mode_t mode);
static int one_byte_header(int fd, struct upatch_host_header *h);

/* The case's working directory in place of the target's, without seals. */
#undef JAVA_DIR
#undef JAVA_ENV_DIR
#undef UPATCHES_DIR
#define JAVA_DIR		"java"
#define JAVA_ENV_DIR		"env"
#define UPATCHES_DIR		"upatches"
#define seal_open_read		plain_open_read
#define seal_write_file_mode	plain_write_file
#define upatch_read_header	one_byte_header

#include "util/java_agent.c"
#include "unit.h"

static char unreadable[PATH_MAX];

static int plain_open_read(const char *path)
{
	int fd;

	if (!strcmp(path, unreadable))
		return -EMFILE;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	return fd < 0 ? -errno : fd;
}

static int plain_write_file(const char *path, const void *data, size_t len, mode_t mode)
{
	int fd, ret;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
	if (fd < 0)
		return -errno;
	ret = write_complete(fd, data, len);
	close(fd);
	return ret;
}

/* An archive here is one byte, the first of its payload digest. */
static int one_byte_header(int fd, struct upatch_host_header *h)
{
	memset(h, 0, sizeof(*h));
	h->type = UPATCH_TYPE_JAVA;
	return read(fd, h->payload_sha256, 1) == 1 ? 0 : -EINVAL;
}

static void archive_unreadable(const char *name)
{
	ASSERT_TRUE(strsprintf(unreadable, sizeof(unreadable), UPATCHES_DIR "/%s.upatch",
			       name) > 0);
}

static void load(const char *name, const char *payload)
{
	char path[PATH_MAX];

	ASSERT_EQ(java_agent_path(name, path, sizeof(path)), 0);
	ASSERT_EQ(plain_write_file(path, "jar", 3, 0644), 0);
	ASSERT_TRUE(strsprintf(path, sizeof(path), UPATCHES_DIR "/%s.upatch", name) > 0);
	ASSERT_EQ(plain_write_file(path, payload, 1, 0600), 0);
}

static void unload(const char *name)
{
	char path[PATH_MAX];

	ASSERT_TRUE(strsprintf(path, sizeof(path), UPATCHES_DIR "/%s.upatch", name) > 0);
	ASSERT_EQ(unlink(path), 0);
}

static void use_target(char *dir, size_t cap)
{
	const char *tmp = getenv("TMPDIR");

	ASSERT_TRUE(strsprintf(dir, cap, "%s/java-agent-sync-XXXXXX", tmp ? tmp : "/tmp") > 0);
	ASSERT_TRUE(mkdtemp(dir));
	ASSERT_EQ(chdir(dir), 0);
	ASSERT_EQ(mkdir(JAVA_DIR, 0755), 0);
	ASSERT_EQ(mkdir(UPATCHES_DIR, 0755), 0);
	load("java-agent", "a");
	load("one", "1");
	load("two", "2");
}

static void remove_dir(const char *path)
{
	const struct dirent *e;
	DIR *d;

	d = opendir(path);
	if (!d)
		return;
	while ((e = readdir(d)))
		unlinkat(dirfd(d), e->d_name, 0);
	closedir(d);
	rmdir(path);
}

static void drop_target(const char *dir)
{
	remove_dir(JAVA_DIR);
	remove_dir(JAVA_ENV_DIR);
	remove_dir(UPATCHES_DIR);
	ASSERT_EQ(chdir("/"), 0);
	rmdir(dir);
}

static bool there(const char *path)
{
	return !access(path, F_OK);
}

static bool indexed(const char *name)
{
	char line[64], *index;
	size_t len = 0;
	bool found;

	if (read_file(JAVA_INDEX_PATH, JAVA_INDEX_MAX, &index, &len))
		return false;
	found = strsprintf(line, sizeof(line), "\nshield %s ", name) > 0 &&
		memmem(index, len, line, strlen(line));
	xfree(index, len + 1);
	return found;
}

static bool jar_kept(const char *name)
{
	char path[PATH_MAX];

	return !java_agent_path(name, path, sizeof(path)) && file_current(path, "jar", 3);
}

static void index_follows_the_archives(void)
{
	char dir[PATH_MAX];

	use_target(dir, sizeof(dir));
	ASSERT_EQ(java_agents_sync(true), 0);
	EXPECT_TRUE(indexed("one"));
	EXPECT_TRUE(indexed("two"));
	EXPECT_TRUE(java_unasked());
	unload("one");
	ASSERT_EQ(java_agents_sync(true), 0);
	EXPECT_FALSE(indexed("one"));
	EXPECT_FALSE(jar_kept("one"));
	EXPECT_TRUE(indexed("two"));
	unload("java-agent");
	ASSERT_EQ(java_agents_sync(true), 0);
	EXPECT_FALSE(there(JAVA_INDEX_PATH));
	EXPECT_FALSE(there(JAVA_ENV_PATH));
	EXPECT_FALSE(java_unasked());
	drop_target(dir);
}

/* A JVM takes a shield out as soon as the index stops naming it. */
static void index_keeps_a_shield_whose_archive_cannot_be_read(void)
{
	char dir[PATH_MAX];

	use_target(dir, sizeof(dir));
	ASSERT_EQ(java_agents_sync(true), 0);
	java_unasked_clear();
	archive_unreadable("one");
	EXPECT_EQ(java_agents_sync(true), -EMFILE);
	EXPECT_TRUE(indexed("one"));
	EXPECT_TRUE(jar_kept("one"));
	EXPECT_FALSE(java_unasked());

	/* What another command changes meanwhile waits for the read. */
	unload("two");
	EXPECT_EQ(java_agents_sync(true), -EMFILE);
	EXPECT_TRUE(indexed("one"));
	EXPECT_TRUE(indexed("two"));
	unreadable[0] = '\0';
	EXPECT_EQ(java_agents_sync(true), 0);
	EXPECT_TRUE(indexed("one"));
	EXPECT_FALSE(indexed("two"));
	EXPECT_TRUE(java_unasked());
	drop_target(dir);
}

/* Without an index every JVM takes every shield out. */
static void index_stays_while_the_agents_archive_cannot_be_read(void)
{
	char dir[PATH_MAX];

	use_target(dir, sizeof(dir));
	ASSERT_EQ(java_agents_sync(true), 0);
	archive_unreadable("java-agent");
	EXPECT_EQ(java_agents_sync(true), -EMFILE);
	EXPECT_TRUE(jar_kept("java-agent"));
	EXPECT_TRUE(indexed("one"));
	EXPECT_TRUE(there(JAVA_ENV_PATH));
	EXPECT_TRUE(java_unasked());
	drop_target(dir);
}

static void agent_unloaded_takes_the_index_whatever_cannot_be_read(void)
{
	char dir[PATH_MAX];

	use_target(dir, sizeof(dir));
	ASSERT_EQ(java_agents_sync(true), 0);
	archive_unreadable("one");
	unload("java-agent");
	EXPECT_EQ(java_agents_sync(true), -EMFILE);
	EXPECT_FALSE(there(JAVA_INDEX_PATH));
	EXPECT_FALSE(there(JAVA_ENV_PATH));
	EXPECT_TRUE(jar_kept("one"));
	drop_target(dir);
}

static void first_index_names_the_shields_that_can_be_read(void)
{
	char dir[PATH_MAX];

	use_target(dir, sizeof(dir));
	archive_unreadable("one");
	EXPECT_EQ(java_agents_sync(true), -EMFILE);
	EXPECT_FALSE(indexed("one"));
	EXPECT_TRUE(indexed("two"));
	EXPECT_TRUE(there(JAVA_ENV_PATH));
	drop_target(dir);
}

static const struct unit_case cases[] = {
	UNIT_CASE(index_follows_the_archives),
	UNIT_CASE(index_keeps_a_shield_whose_archive_cannot_be_read),
	UNIT_CASE(index_stays_while_the_agents_archive_cannot_be_read),
	UNIT_CASE(agent_unloaded_takes_the_index_whatever_cannot_be_read),
	UNIT_CASE(first_index_names_the_shields_that_can_be_read),
	{}
};

UNIT_SUITE(java_agent_sync, cases);

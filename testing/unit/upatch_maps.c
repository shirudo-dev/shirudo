// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <limits.h>
#include <sched.h>
#include <stdbool.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include <linux/bpf.h>
#include <bpf/bpf.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "paths.h"
#include "unit.h"
#include "upatch_maps.h"

static int make_map(enum bpf_map_type type, const char *name, __u32 key_size,
		    __u32 value_size, __u32 max_entries)
{
	LIBBPF_OPTS(bpf_map_create_opts, opts,
		    .map_flags = type == BPF_MAP_TYPE_LPM_TRIE ?
				 BPF_F_NO_PREALLOC : 0);
	int fd;

	if (geteuid())
		unit_skip("needs root to create a BPF map");
	fd = bpf_map_create(type, name, key_size, value_size, max_entries,
			    &opts);
	if (fd < 0 && (errno == EPERM || errno == EACCES))
		unit_skip("the host lets this task create no BPF map");
	ASSERT_TRUE(fd >= 0);
	return fd;
}

static void make_dirs(char *path)
{
	char *slash;

	for (slash = strchr(path + 1, '/'); slash; slash = strchr(slash + 1, '/')) {
		*slash = '\0';
		ASSERT_TRUE(!mkdir(path, 0700) || errno == EEXIST);
		*slash = '/';
	}
	ASSERT_TRUE(!mkdir(path, 0700) || errno == EEXIST);
}

/* A bpffs of the case's own where shirudo keeps its pins, over a /run only this case sees. */
static void use_pins(void)
{
	char dir[PATH_MAX];

	if (geteuid())
		unit_skip("needs root for a private mount of bpffs");
	if (unshare(CLONE_NEWNS))
		unit_skip("cannot make a mount namespace");
	ASSERT_EQ(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), 0);
	ASSERT_EQ(mount("tmpfs", "/run", "tmpfs", 0, NULL), 0);
	ASSERT_TRUE(strscpy(dir, BPFFS_DIR, sizeof(dir)) > 0);
	make_dirs(dir);
	ASSERT_EQ(mount("bpf", BPFFS_DIR, "bpf", 0, NULL), 0);
}

static void pin_map(const char *upatch, const char *name, int fd)
{
	char path[PATH_MAX];

	ASSERT_EQ(upatch_pin_path(path, sizeof(path), upatch, "maps", NULL), 0);
	make_dirs(path);
	ASSERT_EQ(upatch_pin_path(path, sizeof(path), upatch, "maps", name, NULL), 0);
	ASSERT_EQ(bpf_obj_pin(fd, path), 0);
}

static void an_lpm_trie_map_is_read_by_its_keys(void)
{
	static const char net[] = "\x10\x00\x00\x00\x0a\x01\x00\x00";
	static const char host[] = "\x20\x00\x00\x00\x0a\x01\x02\x03";
	struct map_view view = {};
	bool net_first;
	int fd;

	use_pins();
	fd = make_map(BPF_MAP_TYPE_LPM_TRIE, "prefixes", 8, 4, 8);
	ASSERT_EQ(bpf_map_update_elem(fd, net, "node", BPF_ANY), 0);
	ASSERT_EQ(bpf_map_update_elem(fd, host, "peer", BPF_ANY), 0);
	pin_map("fw", "prefixes", fd);

	ASSERT_EQ(upatch_maps_read("fw", "prefixes", 0, 0, &view), 0);
	EXPECT_STREQ(view.type_name, "lpm_trie");
	EXPECT_FALSE(view.skipped);
	EXPECT_FALSE(view.truncated);
	ASSERT_UEQ(view.n_entries, 2);
	net_first = !memcmp(view.entries[0].key, net, 8);
	EXPECT_MEMEQ(view.entries[net_first ? 0 : 1].key, net, 8);
	EXPECT_MEMEQ(view.entries[net_first ? 0 : 1].value, "node", 4);
	EXPECT_MEMEQ(view.entries[net_first ? 1 : 0].key, host, 8);
	EXPECT_MEMEQ(view.entries[net_first ? 1 : 0].value, "peer", 4);
	map_view_free(&view);

	ASSERT_EQ(upatch_maps_read("fw", "prefixes", 1, 0, &view), 0);
	EXPECT_UEQ(view.n_entries, 1);
	EXPECT_TRUE(view.truncated);
	map_view_free(&view);
}

static const struct unit_case cases[] = {
	UNIT_CASE(an_lpm_trie_map_is_read_by_its_keys),
	{}
};

UNIT_SUITE(upatch_maps, cases);

// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <limits.h>
#include <sched.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include <linux/bpf.h>
#include <bpf/bpf.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "attach.h"
#include "identity.h"
#include "io.h"
#include "paths.h"
#include "upatch_maps.h"
#include "unit.h"

/* The outline of doc indent columns in, as one string to free(). */
static char *outline(const char *doc, __u32 indent, int *ret)
{
	size_t len = 0;
	char *out = NULL;
	FILE *f;

	f = open_memstream(&out, &len);
	if (!f)
		return NULL;
	*ret = upatch_maps_outline(f, doc, strlen(doc), indent);
	if (fclose(f)) {
		free(out);
		return NULL;
	}
	return out;
}

static void outline_nests_members_under_their_key(void)
{
	static const char doc[] =
		"{\"a\":1,\"b\":{\"c\":\"x\",\"d\":[1,2.5]},"
		"\"e\":[{\"f\":true,\"g\":null},{\"h\":false}],"
		"\"i\":{},\"j\":[],\"k\":\"\"}";
	static const char want[] =
		"  a: 1\n"
		"  b:\n"
		"    c: x\n"
		"    d:\n"
		"      - 1\n"
		"      - 2.5\n"
		"  e:\n"
		"    - f: true\n"
		"      g: null\n"
		"    - h: false\n"
		"  i: {}\n"
		"  j: []\n"
		"  k: \"\"\n";
	int ret = -1;
	char *out = outline(doc, 2, &ret);

	ASSERT_TRUE(out);
	EXPECT_EQ(ret, 0);
	EXPECT_STREQ(out, want);
	free(out);
}

static void outline_puts_each_element_after_a_dash(void)
{
	static const char doc[] =
		"[[1,2],[],{},{\"a\":{\"b\":1}},[{\"c\":2}]]";
	static const char want[] =
		"- - 1\n"
		"  - 2\n"
		"- []\n"
		"- {}\n"
		"- a:\n"
		"    b: 1\n"
		"- - c: 2\n";
	int ret = -1;
	char *out = outline(doc, 0, &ret);

	ASSERT_TRUE(out);
	EXPECT_EQ(ret, 0);
	EXPECT_STREQ(out, want);
	free(out);
}

static void outline_prints_a_lone_value_and_empty_documents(void)
{
	int ret = -1;
	char *out = outline("5", 0, &ret);

	ASSERT_TRUE(out);
	EXPECT_EQ(ret, 0);
	EXPECT_STREQ(out, "5\n");
	free(out);
	out = outline("{}", 2, &ret);
	ASSERT_TRUE(out);
	EXPECT_EQ(ret, 0);
	EXPECT_STREQ(out, "  {}\n");
	free(out);
}

/* A decoder's strings carry what a map recorded, escapes included. */
static void outline_replaces_control_characters(void)
{
	int ret = -1;
	char *out = outline("{\"a\\u001b[2J\":\"x\\ny\\u0085z\"}", 0, &ret);

	ASSERT_TRUE(out);
	EXPECT_EQ(ret, 0);
	EXPECT_STREQ(out, "a?[2J: x?y??z\n");
	free(out);
}

static void outline_stops_at_a_malformed_document(void)
{
	int ret = 0;
	char *out = outline("{\"a\":1,", 0, &ret);

	ASSERT_TRUE(out);
	EXPECT_EQ(ret, -EINVAL);
	free(out);
}

#define ENTRY(k, v)						\
	{ .key = (const __u8 *)(k), .key_len = sizeof(k) - 1,	\
	  .value = (const __u8 *)(v), .value_len = sizeof(v) - 1 }

static struct attach_map map_of(const char *name,
				const struct attach_map_entry *entries, __u32 nr)
{
	struct attach_map map = { .entries = entries, .nr_entries = nr };

	ASSERT_TRUE(strscpy(map.name, name, sizeof(map.name)) > 0);
	return map;
}

static struct attach_plan plan_of(struct attach_map *maps, __u32 nr)
{
	return (struct attach_plan){ .maps = maps, .nr_maps = nr };
}

static int make_map_flags(enum bpf_map_type type, const char *name,
			  __u32 key_size, __u32 value_size, __u32 max_entries,
			  __u32 flags)
{
	LIBBPF_OPTS(bpf_map_create_opts, opts,
		    .map_flags = flags | (type == BPF_MAP_TYPE_LPM_TRIE ?
					  BPF_F_NO_PREALLOC : 0));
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

static int make_map(enum bpf_map_type type, const char *name, __u32 key_size,
		    __u32 value_size, __u32 max_entries)
{
	return make_map_flags(type, name, key_size, value_size, max_entries, 0);
}

static struct plan_map plan_map(enum bpf_map_type type, const char *name,
				__u32 key_size, __u32 value_size,
				__u32 max_entries)
{
	struct plan_map map;

	ASSERT_EQ(plan_map_of_fd(make_map(type, name, key_size, value_size,
					  max_entries), &map), 0);
	return map;
}

/* A map that no BPF program writes, which is what a plan may own. */
static struct plan_map ownable_map(enum bpf_map_type type, const char *name,
				   __u32 key_size, __u32 value_size,
				   __u32 max_entries)
{
	struct plan_map map;

	ASSERT_EQ(plan_map_of_fd(make_map_flags(type, name, key_size, value_size,
						max_entries, BPF_F_RDONLY_PROG),
				 &map), 0);
	return map;
}

static struct attach_map owned(struct attach_map map)
{
	map.owned = true;
	return map;
}

static struct map_plan_gap gap_of(const struct plan_map *map,
				  const struct attach_map *want)
{
	struct map_plan_gap gap = { UINT_MAX, UINT_MAX };

	ASSERT_EQ(map_plan_compare(map, want, &gap), 0);
	return gap;
}

static __u32 missing_of(const struct plan_map *map,
			const struct attach_map *want)
{
	return gap_of(map, want).missing;
}

static const struct attach_map_entry addrs[] = {
	ENTRY("\x0a\x00\x00\x01", "allowed!"),
	ENTRY("\x0a\x00\x00\x02", "allowed?"),
};

static const struct attach_map_entry slots[] = {
	ENTRY("\x00\x00\x00\x00", "zero\0"),
	ENTRY("\x03\x00\x00\x00", "three"),
};

static void a_map_is_read_as_the_kernel_describes_it(void)
{
	struct plan_map map = plan_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 16);

	EXPECT_UEQ(map.type, BPF_MAP_TYPE_HASH);
	EXPECT_UEQ(map.key_size, 4);
	EXPECT_UEQ(map.value_size, 8);
	EXPECT_UEQ(map.max_entries, 16);
	EXPECT_STREQ(map.name, "node_addrs");
	EXPECT_EQ(plan_map_of_fd(-1, &map), -EBADFD);
}

static void a_plan_writes_its_entries_into_its_maps(void)
{
	struct attach_map wanted[] = {
		map_of("dev_cfg", slots, ARRAY_SIZE(slots)),
		map_of("node_addrs", addrs, ARRAY_SIZE(addrs)),
	};
	struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));
	struct plan_map maps[] = {
		plan_map(BPF_MAP_TYPE_ARRAY, "dev_cfg", 4, 5, 4),
		plan_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 16),
	};
	char value[8];

	EXPECT_UEQ(missing_of(&maps[0], &wanted[0]), 2);
	EXPECT_UEQ(missing_of(&maps[1], &wanted[1]), 2);
	ASSERT_EQ(plan_maps_write("unit", &plan, maps), 0);
	EXPECT_UEQ(missing_of(&maps[0], &wanted[0]), 0);
	EXPECT_UEQ(missing_of(&maps[1], &wanted[1]), 0);
	ASSERT_EQ(bpf_map_lookup_elem(maps[1].fd, "\x0a\x00\x00\x02", value), 0);
	EXPECT_MEMEQ(value, "allowed?", 8);
	ASSERT_EQ(bpf_map_lookup_elem(maps[0].fd, "\x03\x00\x00\x00", value), 0);
	EXPECT_MEMEQ(value, "three", 5);
}

static void an_entry_with_another_value_is_missing(void)
{
	struct attach_map want = map_of("node_addrs", addrs, ARRAY_SIZE(addrs));
	struct plan_map map = plan_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 16);

	ASSERT_EQ(bpf_map_update_elem(map.fd, addrs[0].key, addrs[0].value, BPF_ANY), 0);
	ASSERT_EQ(bpf_map_update_elem(map.fd, addrs[1].key, "refused!", BPF_ANY), 0);
	EXPECT_UEQ(missing_of(&map, &want), 1);
}

static void a_plan_one_map_does_not_take_writes_nothing(void)
{
	static const struct attach_map_entry long_key[] = {
		ENTRY("\x0a\x00\x00\x01\x00", "allowed!"),
	};
	static const struct attach_map_entry short_value[] = {
		ENTRY("\x0a\x00\x00\x01", "allowed"),
	};
	static const struct attach_map_entry *const misfits[] = { long_key, short_value };
	struct plan_map maps[] = {
		plan_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 16),
		plan_map(BPF_MAP_TYPE_HASH, "peer_addrs", 4, 8, 16),
	};
	struct map_plan_gap gap;
	__u32 next_key;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(misfits); i++) {
		struct attach_map wanted[] = {
			map_of("node_addrs", addrs, ARRAY_SIZE(addrs)),
			{ .name = "peer_addrs", .entries = misfits[i], .nr_entries = 1 },
		};
		struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));

		EXPECT_EQ(plan_maps_write("unit", &plan, maps), -EINVAL);
		EXPECT_EQ(map_plan_compare(&maps[1], &wanted[1], &gap), -EINVAL);
		EXPECT_EQ(bpf_map_get_next_key(maps[0].fd, NULL, &next_key), -ENOENT);
		EXPECT_EQ(bpf_map_get_next_key(maps[1].fd, NULL, &next_key), -ENOENT);
	}
}

static void a_plan_writes_hash_array_and_lpm_trie_maps_alone(void)
{
	static const struct attach_map_entry counter[] = {
		ENTRY("\x00\x00\x00\x00", "12345678"),
	};
	struct attach_map wanted[] = { map_of("counters", counter, ARRAY_SIZE(counter)) };
	struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));
	struct plan_map map = plan_map(BPF_MAP_TYPE_PERCPU_ARRAY, "counters", 4, 8, 1);
	struct map_plan_gap gap;

	EXPECT_EQ(plan_maps_write("unit", &plan, &map), -EINVAL);
	EXPECT_EQ(map_plan_compare(&map, &wanted[0], &gap), -EINVAL);
}

static void a_plan_has_no_more_entries_than_its_map_holds(void)
{
	struct attach_map wanted[] = { map_of("node_addrs", addrs, ARRAY_SIZE(addrs)) };
	struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));
	struct plan_map map = plan_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 1);
	__u32 next_key;

	EXPECT_EQ(plan_maps_write("unit", &plan, &map), -EINVAL);
	EXPECT_EQ(bpf_map_get_next_key(map.fd, NULL, &next_key), -ENOENT);
}

static void a_plan_writes_no_index_past_the_end_of_an_array(void)
{
	static const struct attach_map_entry four[] = {
		ENTRY("\x00\x00\x00\x00", "zero"),
		ENTRY("\x03\x00\x00\x00", "four"),
	};
	struct attach_map wanted[] = { map_of("dev_cfg", four, ARRAY_SIZE(four)) };
	struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));
	struct plan_map fits = plan_map(BPF_MAP_TYPE_ARRAY, "dev_cfg", 4, 4, 4);
	struct plan_map ends = plan_map(BPF_MAP_TYPE_ARRAY, "dev_cfg", 4, 4, 3);
	char value[4];

	EXPECT_EQ(plan_maps_write("unit", &plan, &fits), 0);
	EXPECT_EQ(plan_maps_write("unit", &plan, &ends), -EINVAL);
	ASSERT_EQ(bpf_map_lookup_elem(ends.fd, four[0].key, value), 0);
	EXPECT_MEMEQ(value, "\0\0\0\0", 4);
}

static void an_lpm_trie_answers_with_its_longest_prefix(void)
{
	static const struct attach_map_entry net[] = {
		ENTRY("\x10\x00\x00\x00\x0a\x01\x00\x00", "node"),
	};
	static const struct attach_map_entry host_same[] = {
		ENTRY("\x20\x00\x00\x00\x0a\x01\x02\x03", "node"),
	};
	static const struct attach_map_entry host_other[] = {
		ENTRY("\x20\x00\x00\x00\x0a\x01\x02\x03", "peer"),
	};
	struct attach_map wanted[] = { map_of("prefixes", net, ARRAY_SIZE(net)) };
	struct attach_map same = map_of("prefixes", host_same, ARRAY_SIZE(host_same));
	struct attach_map other = map_of("prefixes", host_other, ARRAY_SIZE(host_other));
	struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));
	struct plan_map map = plan_map(BPF_MAP_TYPE_LPM_TRIE, "prefixes", 8, 4, 8);

	EXPECT_UEQ(missing_of(&map, &same), 1);
	ASSERT_EQ(plan_maps_write("unit", &plan, &map), 0);
	EXPECT_UEQ(missing_of(&map, &wanted[0]), 0);
	EXPECT_UEQ(missing_of(&map, &same), 0);
	EXPECT_UEQ(missing_of(&map, &other), 1);
}

static void a_write_the_kernel_refuses_is_its_error(void)
{
	struct attach_map wanted[] = { map_of("node_addrs", addrs, ARRAY_SIZE(addrs)) };
	struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));
	struct plan_map map = plan_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 2);
	char value[8];

	ASSERT_EQ(bpf_map_update_elem(map.fd, "\x7f\x00\x00\x01", "loopback", BPF_ANY), 0);
	EXPECT_EQ(plan_maps_write("unit", &plan, &map), -E2BIG);
	EXPECT_EQ(bpf_map_lookup_elem(map.fd, addrs[0].key, value), 0);
	EXPECT_EQ(bpf_map_lookup_elem(map.fd, addrs[1].key, value), -ENOENT);
}

static void an_owned_map_holds_the_entries_of_its_plan_and_no_others(void)
{
	struct attach_map wanted[] = {
		owned(map_of("node_addrs", addrs, ARRAY_SIZE(addrs))),
	};
	struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));
	struct plan_map map = ownable_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 16);
	struct map_plan_gap gap;
	char value[8];

	ASSERT_EQ(bpf_map_update_elem(map.fd, "\x7f\x00\x00\x01", "loopback", BPF_ANY), 0);
	ASSERT_EQ(bpf_map_update_elem(map.fd, "\xc0\xa8\x00\x01", "gone....", BPF_ANY), 0);
	ASSERT_EQ(bpf_map_update_elem(map.fd, addrs[0].key, addrs[0].value, BPF_ANY), 0);
	gap = gap_of(&map, &wanted[0]);
	EXPECT_UEQ(gap.missing, 1);
	EXPECT_UEQ(gap.stale, 2);

	ASSERT_EQ(plan_maps_write("unit", &plan, &map), 0);
	gap = gap_of(&map, &wanted[0]);
	EXPECT_UEQ(gap.missing, 0);
	EXPECT_UEQ(gap.stale, 0);
	EXPECT_EQ(bpf_map_lookup_elem(map.fd, "\x7f\x00\x00\x01", value), -ENOENT);
	EXPECT_EQ(bpf_map_lookup_elem(map.fd, "\xc0\xa8\x00\x01", value), -ENOENT);
	ASSERT_EQ(bpf_map_lookup_elem(map.fd, addrs[1].key, value), 0);
	EXPECT_MEMEQ(value, "allowed?", 8);
}

static void a_map_the_plan_does_not_own_keeps_its_other_entries(void)
{
	struct attach_map wanted[] = { map_of("node_addrs", addrs, ARRAY_SIZE(addrs)) };
	struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));
	struct plan_map map = ownable_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 16);
	struct map_plan_gap gap;
	char value[8];

	ASSERT_EQ(bpf_map_update_elem(map.fd, "\x7f\x00\x00\x01", "loopback", BPF_ANY), 0);
	ASSERT_EQ(plan_maps_write("unit", &plan, &map), 0);
	gap = gap_of(&map, &wanted[0]);
	EXPECT_UEQ(gap.missing, 0);
	EXPECT_UEQ(gap.stale, 0);
	EXPECT_EQ(bpf_map_lookup_elem(map.fd, "\x7f\x00\x00\x01", value), 0);
}

static void an_owned_map_without_an_entry_is_emptied(void)
{
	struct attach_map wanted[] = { owned(map_of("node_addrs", NULL, 0)) };
	struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));
	struct plan_map map = ownable_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 16);
	__u32 next_key, i;

	for (i = 0; i < 16; i++)
		ASSERT_EQ(bpf_map_update_elem(map.fd, &i, "allowed!", BPF_ANY), 0);
	EXPECT_UEQ(gap_of(&map, &wanted[0]).stale, 16);
	ASSERT_EQ(plan_maps_write("unit", &plan, &map), 0);
	EXPECT_EQ(bpf_map_get_next_key(map.fd, NULL, &next_key), -ENOENT);
}

static void a_full_owned_map_makes_room_for_the_entries_of_its_plan(void)
{
	struct attach_map wanted[] = {
		owned(map_of("node_addrs", addrs, ARRAY_SIZE(addrs))),
	};
	struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));
	struct plan_map map = ownable_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 2);
	struct map_plan_gap gap;

	ASSERT_EQ(bpf_map_update_elem(map.fd, "\x7f\x00\x00\x01", "loopback", BPF_ANY), 0);
	ASSERT_EQ(bpf_map_update_elem(map.fd, addrs[0].key, addrs[0].value, BPF_ANY), 0);
	ASSERT_EQ(plan_maps_write("unit", &plan, &map), 0);
	gap = gap_of(&map, &wanted[0]);
	EXPECT_UEQ(gap.missing, 0);
	EXPECT_UEQ(gap.stale, 0);
}

static void an_owned_lpm_trie_is_compared_by_its_keys(void)
{
	static const struct attach_map_entry net[] = {
		ENTRY("\x10\x00\x00\x00\x0a\x01\x00\x00", "node"),
	};
	static const struct attach_map_entry host[] = {
		ENTRY("\x20\x00\x00\x00\x0a\x01\x02\x03", "node"),
	};
	struct attach_map wanted[] = { owned(map_of("prefixes", host, ARRAY_SIZE(host))) };
	struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));
	struct plan_map map = ownable_map(BPF_MAP_TYPE_LPM_TRIE, "prefixes", 8, 4, 8);
	struct map_plan_gap gap;
	char value[4];

	ASSERT_EQ(bpf_map_update_elem(map.fd, net[0].key, net[0].value, BPF_ANY), 0);
	gap = gap_of(&map, &wanted[0]);
	EXPECT_UEQ(gap.missing, 1);
	EXPECT_UEQ(gap.stale, 1);

	ASSERT_EQ(plan_maps_write("unit", &plan, &map), 0);
	gap = gap_of(&map, &wanted[0]);
	EXPECT_UEQ(gap.missing, 0);
	EXPECT_UEQ(gap.stale, 0);
	EXPECT_EQ(bpf_map_lookup_elem(map.fd, host[0].key, value), 0);
	EXPECT_EQ(bpf_map_lookup_elem(map.fd, "\x20\x00\x00\x00\x0a\x01\x09\x09", value),
		  -ENOENT);
}

static void a_plan_owns_no_array_and_no_map_a_program_writes(void)
{
	struct attach_map addrs_owned[] = {
		owned(map_of("node_addrs", addrs, ARRAY_SIZE(addrs))),
	};
	struct attach_map slots_owned[] = {
		owned(map_of("dev_cfg", slots, ARRAY_SIZE(slots))),
	};
	struct attach_plan by_addr = plan_of(addrs_owned, ARRAY_SIZE(addrs_owned));
	struct attach_plan by_slot = plan_of(slots_owned, ARRAY_SIZE(slots_owned));
	struct plan_map written = plan_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 16);
	struct plan_map array = ownable_map(BPF_MAP_TYPE_ARRAY, "dev_cfg", 4, 5, 4);
	struct map_plan_gap gap;
	__u32 next_key;
	char value[8];

	ASSERT_EQ(bpf_map_update_elem(written.fd, "\x7f\x00\x00\x01", "loopback", BPF_ANY), 0);
	EXPECT_EQ(plan_maps_write("unit", &by_addr, &written), -EINVAL);
	EXPECT_EQ(map_plan_compare(&written, &addrs_owned[0], &gap), -EINVAL);
	EXPECT_EQ(bpf_map_lookup_elem(written.fd, "\x7f\x00\x00\x01", value), 0);
	EXPECT_EQ(bpf_map_get_next_key(written.fd, "\x7f\x00\x00\x01", &next_key), -ENOENT);

	EXPECT_EQ(plan_maps_write("unit", &by_slot, &array), -EINVAL);
	EXPECT_EQ(map_plan_compare(&array, &slots_owned[0], &gap), -EINVAL);
	ASSERT_EQ(bpf_map_lookup_elem(array.fd, slots[1].key, value), 0);
	EXPECT_MEMEQ(value, "\0\0\0\0\0", 5);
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

/* What names the bpffs that plan_maps_open() takes the pins of a upatch from. */
static void pin_identity(void)
{
	LIBBPF_OPTS(bpf_map_create_opts, opts,
		    .map_flags = shirudo_guard_maps[GUARD_IDENTITY].flags);
	const struct guard_map *map = &shirudo_guard_maps[GUARD_IDENTITY];
	struct identity id = {};
	struct stat st;
	__u32 zero = 0;
	int fd;

	ASSERT_EQ(stat(BPFFS_DIR, &st), 0);
	id.sb_dev = kernel_dev(st.st_dev);
	fd = bpf_map_create(map->type, map->name, map->key_size, map->value_size,
			    map->max_entries, &opts);
	if (fd < 0 && (errno == EPERM || errno == EACCES))
		unit_skip("the host lets this task create no BPF map");
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(bpf_map_update_elem(fd, &zero, &id, BPF_ANY), 0);
	ASSERT_EQ(bpf_obj_pin(fd, IDENTITY_PIN), 0);
	close(fd);
}

static void the_maps_of_a_plan_open_from_the_pins_of_its_upatch(void)
{
	struct attach_map wanted[] = {
		map_of("dev_cfg", slots, ARRAY_SIZE(slots)),
		map_of("node_addrs", addrs, ARRAY_SIZE(addrs)),
	};
	struct attach_map absent[] = {
		map_of("dev_cfg", slots, ARRAY_SIZE(slots)),
		map_of("peer_addrs", addrs, ARRAY_SIZE(addrs)),
	};
	struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));
	struct attach_plan other = plan_of(absent, ARRAY_SIZE(absent));
	struct plan_map *maps = NULL;

	use_pins();
	pin_map("fw", "node_addrs", make_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 16));
	pin_map("fw", "dev_cfg", make_map(BPF_MAP_TYPE_ARRAY, "dev_cfg", 4, 5, 4));
	pin_map("nat", "peer_addrs", make_map(BPF_MAP_TYPE_HASH, "peer_addrs", 4, 8, 16));

	EXPECT_EQ(plan_maps_open("fw", &plan, &maps), -ENODEV);
	pin_identity();
	ASSERT_EQ(plan_maps_open("fw", &plan, &maps), 0);
	EXPECT_UEQ(maps[0].type, BPF_MAP_TYPE_ARRAY);
	EXPECT_STREQ(maps[0].name, "dev_cfg");
	EXPECT_UEQ(maps[1].type, BPF_MAP_TYPE_HASH);
	EXPECT_STREQ(maps[1].name, "node_addrs");
	EXPECT_EQ(plan_maps_write("fw", &plan, maps), 0);
	EXPECT_UEQ(missing_of(&maps[0], &wanted[0]), 0);
	EXPECT_UEQ(missing_of(&maps[1], &wanted[1]), 0);
	plan_maps_close(maps, plan.nr_maps);

	maps = NULL;
	EXPECT_EQ(plan_maps_open("fw", &other, &maps), -ENOENT);
	EXPECT_TRUE(!maps);
	EXPECT_EQ(plan_maps_open("absent", &plan, &maps), -ENOENT);
}

static void the_maps_of_a_plan_are_not_those_a_mount_puts_at_their_path(void)
{
	struct attach_map wanted[] = {
		map_of("node_addrs", addrs, ARRAY_SIZE(addrs)),
	};
	struct attach_plan plan = plan_of(wanted, ARRAY_SIZE(wanted));
	char fw[PATH_MAX], nat[PATH_MAX];
	struct plan_map *maps = NULL;

	use_pins();
	pin_identity();
	pin_map("fw", "node_addrs", make_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 16));
	pin_map("nat", "node_addrs", make_map(BPF_MAP_TYPE_HASH, "node_addrs", 4, 8, 16));
	ASSERT_EQ(upatch_pin_path(fw, sizeof(fw), "fw", NULL), 0);
	ASSERT_EQ(upatch_pin_path(nat, sizeof(nat), "nat", NULL), 0);
	ASSERT_EQ(mount(nat, fw, NULL, MS_BIND, NULL), 0);

	EXPECT_EQ(plan_maps_open("fw", &plan, &maps), -EXDEV);
	EXPECT_TRUE(!maps);
	ASSERT_EQ(plan_maps_open("nat", &plan, &maps), 0);
	plan_maps_close(maps, plan.nr_maps);
}

static const struct unit_case cases[] = {
	UNIT_CASE(outline_nests_members_under_their_key),
	UNIT_CASE(outline_puts_each_element_after_a_dash),
	UNIT_CASE(outline_prints_a_lone_value_and_empty_documents),
	UNIT_CASE(outline_replaces_control_characters),
	UNIT_CASE(outline_stops_at_a_malformed_document),
	UNIT_CASE(a_map_is_read_as_the_kernel_describes_it),
	UNIT_CASE(a_plan_writes_its_entries_into_its_maps),
	UNIT_CASE(an_entry_with_another_value_is_missing),
	UNIT_CASE(a_plan_one_map_does_not_take_writes_nothing),
	UNIT_CASE(a_plan_writes_hash_array_and_lpm_trie_maps_alone),
	UNIT_CASE(a_plan_has_no_more_entries_than_its_map_holds),
	UNIT_CASE(a_plan_writes_no_index_past_the_end_of_an_array),
	UNIT_CASE(an_lpm_trie_answers_with_its_longest_prefix),
	UNIT_CASE(a_write_the_kernel_refuses_is_its_error),
	UNIT_CASE(an_owned_map_holds_the_entries_of_its_plan_and_no_others),
	UNIT_CASE(a_map_the_plan_does_not_own_keeps_its_other_entries),
	UNIT_CASE(an_owned_map_without_an_entry_is_emptied),
	UNIT_CASE(a_full_owned_map_makes_room_for_the_entries_of_its_plan),
	UNIT_CASE(an_owned_lpm_trie_is_compared_by_its_keys),
	UNIT_CASE(a_plan_owns_no_array_and_no_map_a_program_writes),
	UNIT_CASE(an_lpm_trie_map_is_read_by_its_keys),
	UNIT_CASE(the_maps_of_a_plan_open_from_the_pins_of_its_upatch),
	UNIT_CASE(the_maps_of_a_plan_are_not_those_a_mount_puts_at_their_path),
	{}
};

UNIT_SUITE(upatch_maps, cases);

/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The attach script of a upatch: run for the plan it returns, which says
 * which program goes on which device and into which file.
 */

#ifndef SHIRUDO_ATTACH_H
#define SHIRUDO_ATTACH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include <linux/types.h>

#include <shirudo/misc.h>
#include <shirudo/upatch.h>

struct attach_recorder;
struct attach_recording;
struct json_emit;
struct prog_spec;
struct upatch;

#define ATTACH_LINKS_MAX	65536u
/* Of them, the links that go into a file. */
#define ATTACH_PROBES_MAX	1024u
/* The longest path of such a file, and its terminator. */
#define ATTACH_PROBE_FILE_SIZE	4096
#define ATTACH_PROBE_EXPECT_MAX	32u
/* A cookie is a number of Lua, a double, which holds every whole number up to here. */
#define ATTACH_PROBE_COOKIE_MAX	(1ULL << 53)
#define ATTACH_MAPS_MAX		64u
#define ATTACH_MAP_ENTRIES_MAX	65536u
/* The keys and values of a plan's entries together. */
#define ATTACH_MAP_BYTES_MAX	(4u << 20)
/* BPF_OBJ_NAME_LEN, the size of a map's name with its terminator. */
#define ATTACH_MAP_NAME_SIZE	16
#define ATTACH_LABELS_MAX	1024u
/* UPATCH_POLICY_PATH_LEN_MAX, the longest path of a policy label, and its terminator. */
#define ATTACH_LABEL_PATH_SIZE	256

/* Why the script runs, which it reads as input.reason. */
enum attach_reason {
	ATTACH_REASON_LOAD,
	ATTACH_REASON_BOOT,
	ATTACH_REASON_EVENT,
};

struct attach_source {
	const char	*name;
	const char	*text;
	size_t		len;
};

/* Where the links of a plan put a program. */
enum attach_site {
	/* Nowhere: the signed metadata of the program says where it attaches. */
	ATTACH_SITE_NONE,
	ATTACH_SITE_DEVICE,
	/* A uprobe or uretprobe program whose section names no binary. */
	ATTACH_SITE_FILE,
};

struct attach_program {
	const char		*name;
	const char		*section;
	enum attach_site	site;
};

struct attach_script {
	/* Loaded into one state in this order. */
	const struct attach_source	*sources;
	__u32				nr_sources;
	/* The global function that returns the plan. */
	const char			*entrypoint;
	/* The one that returns the body of a log record, or NULL. */
	const char			*export;
	const struct attach_program	*programs;
	__u32				nr_programs;
	/* The upatch shares shirudo's policy maps: only then may a plan label a file. */
	bool				policy;
};

struct attach_link {
	/* An index into the script's programs. */
	__u32	program;
	__u32	ifindex;
	/* on_refusal is "skip": a link the kernel refuses is left out. */
	bool	skip_refused;
};

/*
 * A link that puts a program into the file at an absolute path, at an
 * offset of the build the path has to hold.
 */
struct attach_probe {
	/* An index into the script's programs. */
	__u32	program;
	char	file[ATTACH_PROBE_FILE_SIZE];
	__u8	build_id[UPATCH_BUILD_ID_MAX];
	__u32	build_id_len;
	__u32	offset;
	/* What the program reads with bpf_get_attach_cookie(). */
	__u64	cookie;
	/* The bytes the file has to hold at the offset, of a link that names some. */
	__u8	expect[ATTACH_PROBE_EXPECT_MAX];
	__u32	expect_len;
	/* on_refusal is "skip", as of a link on a device. */
	bool	skip_refused;
};

/* An entry the plan wants in a map, its key and value bytes of the plan. */
struct attach_map_entry {
	const __u8	*key;
	const __u8	*value;
	__u32		key_len;
	__u32		value_len;
	/* An index into the plan's maps. */
	__u32		map;
};

/* A map the plan writes: its entries by key, each key once. */
struct attach_map {
	char				name[ATTACH_MAP_NAME_SIZE];
	const struct attach_map_entry	*entries;
	__u32				nr_entries;
	/* The map is to hold these entries and no others. */
	bool				owned;
};

/*
 * A policy bit the plan wants on the file at the path, or on each regular
 * file a pattern in the last component of the path matches. With a build
 * ID, only on a regular file among them that has this GNU build ID.
 */
struct attach_label {
	char	path[ATTACH_LABEL_PATH_SIZE];
	__u64	bit;
	__u8	build_id[UPATCH_BUILD_ID_MAX];
	/* 0 for a label of any file. */
	__u32	build_id_len;
};

/*
 * The links by program, then by device, each at most once, the probes by
 * program, file, build ID, offset and cookie, each at most once, the maps
 * by name, and the labels by path, then by build ID, then by bit, each at
 * most once.
 */
struct attach_plan {
	struct attach_link	*links;
	__u32			nr_links;
	struct attach_probe	*probes;
	__u32			nr_probes;
	struct attach_map	*maps;
	__u32			nr_maps;
	struct attach_map_entry	*entries;
	__u32			nr_entries;
	__u8			*bytes;
	size_t			bytes_len;
	struct attach_label	*labels;
	__u32			nr_labels;
};

/*
 * Runs the script and checks the plan it returns against the script's
 * programs. -EINVAL, after a message, for a script that fails, by an
 * error, its instruction budget, its memory limit or its deadline, and
 * for a plan the check refuses: there is then no plan, which is not a
 * plan without links. -ENOMEM when the state cannot be made. Free a plan
 * with attach_plan_free().
 *
 * u is the upatch of the script, whose .rodata variables the function
 * reads as input.rodata, or NULL for an empty table. The run parses the
 * BTF of u, so its caller has the bytes verified first.
 *
 * The script reads the build ID of a file in root_fd, where
 * open_in_root() resolves its path: -1 for the caller's root.
 */
int attach_script_plan(int root_fd, const struct attach_script *script,
		       const struct upatch *u, enum attach_reason reason,
		       struct attach_plan *plan);
void attach_plan_free(struct attach_plan *plan);

/*
 * As attach_script_plan() in the caller's root, and adds each dump the
 * kernel answers to the recorder, the dumps of a run that fails among them. A dump the recorder
 * cannot take changes nothing of the run: attach_recorder_bytes() says so.
 */
int attach_script_record(const struct attach_script *script,
			 const struct upatch *u, enum attach_reason reason,
			 struct attach_recorder *recorder,
			 struct attach_plan *plan);

/*
 * As attach_script_plan(), with the dumps answered from the recording
 * attach_recording_parse() read: the run opens no socket, and a dump the
 * recording does not hold fails the script. The answers count toward the
 * limits of a run as the kernel's do.
 */
int attach_script_replay(const struct attach_script *script,
			 const struct upatch *u, enum attach_reason reason,
			 struct attach_recording *recording,
			 struct attach_plan *plan);

/*
 * The plan as a report shows it, after the lines of what it is a plan of:
 * the sections Links, Uprobe links for a script with a program that goes
 * into files, Map entries, Owned maps and Policy labels, with a key or a
 * value in hex and cut after 32 bytes. The names and paths go out
 * sanitized, since a replay reads them from a file nothing has verified.
 */
void attach_plan_print(FILE *out, const struct attach_script *script,
		       const struct attach_plan *plan);

/*
 * The same as the members links, map_entries, owned_maps and
 * policy_labels of the open object, each key and value whole.
 */
void attach_plan_emit(struct json_emit *e, const struct attach_script *script,
		      const struct attach_plan *plan);

/* The link of the plan for the program on the device, or NULL. */
const struct attach_link *attach_plan_find(const struct attach_plan *plan,
					   __u32 program, __u32 ifindex);

/*
 * The order of two probes: by program, file, build ID, offset and cookie,
 * which is what makes a probe the one it is.
 */
int attach_probe_compare(const struct attach_probe *a, const struct attach_probe *b);

/* The order of a map's entries: by the bytes of the key, the shorter of two that agree first. */
static inline int attach_key_compare(const struct attach_map_entry *entry,
				     const void *key, __u32 len)
{
	int order = memcmp(entry->key, key, min(entry->key_len, len));

	if (order)
		return order;
	if (entry->key_len != len)
		return entry->key_len < len ? -1 : 1;
	return 0;
}

/*
 * The entry of the map with the len bytes at key for its key, or NULL.
 * Here, so that code that reads a plan needs nothing of the interpreter.
 */
static inline const struct attach_map_entry *
attach_map_find(const struct attach_map *map, const void *key, __u32 len)
{
	__u32 low = 0, high = map->nr_entries;

	while (low < high) {
		__u32 mid = low + (high - low) / 2;
		int order = attach_key_compare(&map->entries[mid], key, len);

		if (!order)
			return &map->entries[mid];
		if (order < 0)
			low = mid + 1;
		else
			high = mid;
	}
	return NULL;
}

struct policy_label;

/*
 * The files and the bits of the labels the plan has for the path and the
 * build ID of the one at first, as policy_label_set() takes them. Returns
 * the index of the first label of another path or build ID, or the number
 * of labels.
 */
__u32 attach_plan_label(const struct attach_plan *plan, __u32 first,
			struct policy_label *label);

/*
 * A link as shirudo found it, a row of the export function's
 * input.attached: on a device, or with file in a file, whose row has the
 * build ID in hexadecimal, the offset and the cookie where a device's
 * has the ifindex.
 */
struct attach_export_link {
	/* NULL for a link in a file whose pin holds no program of the upatch. */
	const char	*program;
	__u32		ifindex;
	bool		in_file;
	/* NULL for a link no plan names. */
	const char	*file;
	const char	*build_id;
	__u32		offset;
	__u64		cookie;
	const char	*state;
	/* NULL for a link without one. */
	const char	*reason;
};

/*
 * Runs the script's export function over the links and writes the table
 * it returns as an OTLP AnyValue of at most max_bytes, which the caller
 * frees with xfree(*out, *out_len + 1). -ENODATA for a script that names
 * no export function, -EINVAL, after a message, for one that fails as a
 * plan's run does or returns what a log record cannot hold, or -ENOMEM.
 * u is what it is to attach_script_plan().
 */
int attach_script_export(const struct attach_script *script,
			 const struct upatch *u,
			 const struct attach_export_link *links, __u32 nr_links,
			 size_t max_bytes, char **out, size_t *out_len);

/* The script a upatch carries, with what its struct attach_script points at. */
struct attach_upatch_script {
	struct attach_script	script;
	struct attach_source	*sources;
	struct attach_program	*programs;
	char			*strings;
	size_t			strings_size;
};

/*
 * The attach script of u with the programs of specs, each with the site
 * its attach kind gives it. -ENOENT for a upatch without a script,
 * -EINVAL when its script names another number of programs than nr_progs
 * or a section name with a NUL in it, or -ENOMEM. The sources stay the
 * bytes of u, which is closed after attach_script_close().
 */
int attach_script_open(const struct upatch *u, const struct prog_spec *specs,
		       __u32 nr_progs, struct attach_upatch_script *out);
void attach_script_close(struct attach_upatch_script *s);

/* A device link of a upatch that is pinned, as the kernel reports it. */
struct attach_pinned {
	/* The n of its pin link_<n>. */
	__u32	pin;
	__u32	link_id;
	/* An index into the upatch's programs. */
	__u32	program;
	/* 0 when no device of this network namespace runs the program by it. */
	__u32	ifindex;
	/*
	 * The index its device has in another network namespace, 0 for a
	 * device that is here or gone.
	 */
	__u32	away;
};

struct attach_pins {
	struct attach_pinned	*links;
	__u32			nr_links;
	__u32			room;
	bool			sorted;
};

int attach_pins_add(struct attach_pins *pins, const struct attach_pinned *link);
void attach_pins_free(struct attach_pins *pins);

/* By program, then by device, then by the index of a device that is away. */
void attach_pins_sort(struct attach_pins *pins);

/* Whether a pinned link puts the program on the device. */
bool attach_pins_hold(struct attach_pins *pins, __u32 program, __u32 ifindex);

/*
 * Whether another pinned link of its program reads as on the device of
 * the i-th. A device runs one XDP program, so one of the two is on a
 * device that is away and has that index where it is, and nothing here
 * tells which.
 */
bool attach_pin_ambiguous(const struct attach_pins *pins, __u32 i);

/*
 * Whether the i-th pinned link, one made since the plan was last read,
 * is on a device the plan names for its program. An ambiguous one is
 * not: the device it was made on can be the one that is away, with the
 * other link as the reason it reads as here.
 */
bool attach_pin_confirmed(const struct attach_plan *plan,
			  const struct attach_pins *pins, __u32 i);

/*
 * Whether the pinned links are those of the plan: each on a device the
 * plan names for its program, and each link of the plan pinned. A link
 * whose device is away is no plan's and stays; one whose device is gone
 * is still to remove.
 */
bool attach_plan_applied(const struct attach_plan *plan,
			 struct attach_pins *pins);

#endif /* SHIRUDO_ATTACH_H */

/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Whether the archive of a loaded upatch is still what was loaded.
 */

#ifndef SHIRUDO_UTIL_UPATCH_VERIFY_H
#define SHIRUDO_UTIL_UPATCH_VERIFY_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/types.h>
#include <shirudo/upatch.h>

#include "attach.h"
#include "upatch.h"

struct prog_spec;
struct upatch;

/*
 * SHA-256 of the loader's instructions, then the data: what a header's
 * payload_sha256 claims and the pin directory, the register and an
 * unload directive record. 0, or a negative errno with out zeroed.
 */
int upatch_payload_digest(const struct upatch *u,
			  __u8 out[UPATCH_PAYLOAD_HASH_LEN]) __must_check;

/*
 * What the kernel checks of a BPF upatch, checked in userspace for a Java
 * one, which has no loader: the signed type and name, the section its
 * direction needs, the payload digest, and the signature over the data
 * under a certificate of the runtime's set that the .bpf keyring still
 * holds. -EBADMSG for a malformed or mismatched upatch, -EKEYREJECTED
 * for a signature no such certificate made, or another negative errno
 * when the check could not run.
 */
int java_upatch_verify(const struct upatch *u) __must_check;

/*
 * 0 with the artifact open in *out, -ESTALE when it is not what payload
 * names, or another negative errno when the check itself could not run.
 * The bytes are hashed, not the header's claim about them.
 */
int upatch_verify_fd(int fd, const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
		     struct upatch *out);
int upatch_archive_verify(const char *name,
			  const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			  struct upatch *out);

/*
 * 1 when every link the signed metadata of the archive at path implies is
 * pinned for name, 0 when one is missing, -ESTALE when the archive is gone
 * or unusable, or another negative errno when that cannot be told.
 */
int upatch_links_complete(const char *name, const char *path);

/* Whether the archive of a loaded upatch, read as it is, has an attach script. */
bool upatch_archive_scripted(const char *name);

/*
 * As upatch_archive_verify(), with the signed attach metadata of every
 * program in *specs, which prog_specs_free() releases.
 */
int upatch_archive_specs(const char *name,
			 const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			 struct upatch *u, struct prog_spec **specs);

struct attach_pins;

/*
 * The device links pinned for name: of each the number of its pin, the
 * program of specs it runs, by the id of that program's pin, and the
 * device of this network namespace that runs the program through it, 0
 * when none does: the device is gone, or it is in another namespace,
 * with the index it has there.
 * *next is the first number no link pin of name has, a device link or
 * not. -ESTALE for a device link that runs no program of name,
 * -EOVERFLOW when no number is left, or another negative errno when a
 * pin or a device cannot be read. attach_pins_free() releases the links
 * either way.
 */
int upatch_device_pins(const char *name, const struct prog_spec *specs,
		       __u32 nr_progs, struct attach_pins *pins, __u32 *next);

struct tcx_members;

/* Whether a tcx program is pinned for name. */
bool upatch_tcx_pinned(const char *name);

/*
 * The tcx links of every loaded upatch, each with its upatch and the
 * index of the program it runs, by the id of that program's pin, and
 * the tcx programs and orders of each upatch from its archive. A chain
 * is read against them: a link of a chain that is none of them is no
 * upatch's. A upatch whose pins have no payload, which no load finished,
 * is left out. 0, or a negative errno with no members: -ESTALE for an
 * archive that is not what was loaded, with the name of its upatch in
 * stale. tcx_members_free() releases them.
 */
int upatch_tcx_members(struct tcx_members *members,
		       char stale[UPATCH_NAME_MAX + 1]);

struct measured_set;

/*
 * The payload loaded under name: the one its pins record, else the
 * archived one of a Java upatch whose jar is installed as archived.
 * -ENOENT when neither, -ESTALE for a Java load whose jar is missing or
 * another, or another negative errno when that cannot be told.
 */
int upatch_loaded_payload(const char *name,
			  __u8 payload[UPATCH_PAYLOAD_HASH_LEN]) __must_check;

/*
 * 1 when a upatch of this type is loaded under name with this payload, 0
 * when the name holds another payload or nothing of that type, -errno
 * when that cannot be told.
 */
int upatch_loaded_as(const char *name, __u32 type,
		     const __u8 payload[UPATCH_PAYLOAD_HASH_LEN]) __must_check;

/*
 * 1 when the archive of name holds this payload, as
 * upatch_archive_verify() checks it, 0 when it holds another or there is
 * none, -errno when that cannot be told.
 */
int upatch_archived_as(const char *name,
		       const __u8 payload[UPATCH_PAYLOAD_HASH_LEN]) __must_check;

/*
 * The upatches the set holds that do not run: no pin directory, and for a
 * Java one no jar installed as archived; a BPF one is detached with no
 * unload of record, which only a task with runtime authority does. cb runs
 * for each; the number found, or -errno when a pin cannot be looked up.
 */
int upatch_unpinned(const struct measured_set *s,
		    int (*cb)(const char *name, void *ctx), void *ctx);

/*
 * Whether the set holds name with the payload its pin directory records,
 * which is left in payload when the directory records one.
 */
bool upatch_pin_measured(const struct measured_set *s, const char *name,
			 __u8 payload[UPATCH_PAYLOAD_HASH_LEN]);

/*
 * The checks status makes of the upatches the set holds, in one walk that
 * reads and hashes each archive once. Each callback that is not NULL
 * runs for a hit, and a non-zero return ends the walk.
 * changed: a upatch with a device program whose archive is not what was
 * loaded.
 * lost: a upatch missing a link, or whose archive is gone or unusable.
 * uncovered: a difference between the plan of a upatch's attach script,
 * which the check runs, and its pinned device links and maps: a device
 * the plan names that does not run the program, and why; a device that
 * runs it and that the plan does not name; with dev NULL, a map that
 * lacks entries of the plan or, when the plan owns it, holds others, or
 * a script that failed, so that there is no plan to compare.
 * skipped: a device the plan names with on_refusal "skip" that refuses
 * the program, and why: the device shows the reason, or the set holds
 * its driver's refusal of that program. That is the plan applied, so it
 * is no difference; without either the device counts as uncovered.
 * away: a link whose device is in another network namespace, with the
 * index it has there. No plan names that device and the link stays, so
 * it is no difference either.
 * link: each device link a plan names or a pin holds, for every upatch
 * in the order of the walk: the pinned ones by program and device, then
 * the ones the plan names and no pin holds, in the plan's order. A link
 * whose device is gone has no row. Then each link into a file: the ones
 * the plan names, in the plan's order, then the pinned ones it does not
 * name. A pinned link into a file that the plan does not name counts as
 * one difference for all of its upatch. A link of the plan that is not
 * in its file is no difference: its file is uncovered_binary's.
 * uncovered_binary: a file a upatch labels or probes that runs without
 * it, and why, a upatch boot restore left out for its file included. A
 * file that a link of the plan names is one when it lacks a link the plan
 * has for its build, or holds a build the plan does not cover, whatever
 * on_refusal its links have.
 * With only set, the walk checks that upatch alone, and not the order of
 * the chains, which is of all of them.
 */
enum upatch_link_state {
	/* Pinned, on a device or in a file the plan names for its program. */
	UPATCH_LINK_ATTACHED,
	/*
	 * In the plan and not pinned, and the device shows no reason; of a
	 * link into a file, whatever keeps it out.
	 */
	UPATCH_LINK_PENDING,
	/*
	 * In the plan and not pinned, for the reason the device shows, or
	 * the file where it holds other bytes than the link expects.
	 */
	UPATCH_LINK_REFUSED,
	/*
	 * The same, of a link the plan leaves out when it is refused, or
	 * when its path names no file of its build; of a link into a file,
	 * also when this boot's records hold the kernel's refusal.
	 */
	UPATCH_LINK_SKIPPED,
	/* Pinned, and the plan does not name it for its program. */
	UPATCH_LINK_UNPLANNED,
	/* Pinned, and its device is in another network namespace. */
	UPATCH_LINK_AWAY,
};

/* A link of a plan or of a pin, on a device or in a file. */
struct upatch_device_link {
	const char		*upatch;
	/*
	 * The function, and its signed section name. NULL for a link in a
	 * file whose pin holds no program of the upatch.
	 */
	const char		*program;
	const char		*section;
	/* Of a device that is away, the index it has there. */
	__u32			ifindex;
	/* NULL for a device that is away or whose name cannot be read. */
	const char		*device;
	enum upatch_link_state	state;
	/* NULL for a link that is attached or away. */
	const char		*reason;
	/* The place of an attached tcx link in its chain, from 1; else 0. */
	__u32			position;
	/* In a file, which has the fields below in place of a device. */
	bool			in_file;
	/* The path and the build ID in hexadecimal; NULL for a link no plan names. */
	const char		*file;
	const char		*build_id;
	__u32			offset;
	__u64			cookie;
	/* Of a link that is not attached: its path holds no file of its build. */
	bool			no_file;
};

/* The word for a state in reports: attached, pending, and so on. */
const char *upatch_link_state_name(enum upatch_link_state state);

struct upatch_checks {
	int			(*changed)(const char *name, void *ctx);
	void			*changed_ctx;
	int			(*lost)(const char *name, void *ctx);
	void			*lost_ctx;
	int			(*uncovered)(const char *name, const char *dev,
					     const char *why, void *ctx);
	void			*uncovered_ctx;
	int			(*skipped)(const char *name, const char *dev,
					   const char *why, void *ctx);
	void			*skipped_ctx;
	int			(*away)(const char *name, __u32 ifindex,
					void *ctx);
	void			*away_ctx;
	int			(*link)(const struct upatch_device_link *link,
					void *ctx);
	void			*link_ctx;
	int			(*uncovered_binary)(const char *name,
						    const char *path,
						    const char *why, void *ctx);
	void			*uncovered_binary_ctx;
	const char		*only;
	int			nr_changed;
	int			nr_lost;
	int			nr_uncovered;
	int			nr_skipped;
	int			nr_away;
	/* The upatches whose plan was compared with their pins. */
	int			nr_plans;
	/* The upatches whose attach script failed. */
	int			nr_failed_scripts;
	int			nr_uncovered_binaries;
	/* The first changed or lost check that could not run. */
	int			check_err;
	/* The first coverage check that could not run. */
	int			coverage_err;
	/* The first check of a labeled or probed file that could not run. */
	int			binary_coverage_err;
};

/* The counts hold what was found even when a callback ends the walk. */
void upatch_checks_run(const struct measured_set *s, struct upatch_checks *c);

struct json_emit;

/* The rows a walk gave, kept. Each row owns what it points at. */
struct upatch_link_table {
	struct upatch_device_link	*rows;
	__u32				nr;
	__u32				room;
};

/* The link callback of a walk whose ctx is the table. */
int upatch_link_table_add(const struct upatch_device_link *link, void *ctx);
void upatch_link_table_free(struct upatch_link_table *table);

/* The rows of the links on devices, and of the links into files. */
__u32 upatch_link_table_count(const struct upatch_link_table *table, bool in_file);

/*
 * The device links of the loaded upatch name, read under the register
 * lock: 0 with its rows in table, none for a upatch without a device
 * program. -ENOENT when the records of this boot do not hold what is
 * pinned under name, so that nothing vouches for its script, -ESTALE
 * when its archive is not what was loaded, -EINVAL when the script
 * failed, -EXDEV outside the initial network namespace, or another
 * negative errno. upatch_link_table_free() releases the rows either way.
 */
int upatch_device_links(const char *name, struct upatch_link_table *table);

/*
 * The body of the log record the loaded upatch name exports about its
 * links: what the export function of its attach script returns for the
 * rows of upatch_device_links(), read and run under the register lock,
 * as an OTLP AnyValue of at most max_bytes, which xfree(*out, *out_len +
 * 1) releases. -ENODATA for a upatch without a script or with one that
 * names no export function, -EINVAL when a function of the script
 * failed, and the other errors of upatch_device_links().
 */
int upatch_links_export(const char *name, size_t max_bytes, char **out,
			size_t *out_len);

struct attach_recorder;

/* The plan of a loaded upatch, with what its links and names point into. */
struct upatch_planned {
	struct upatch			u;
	struct prog_spec		*specs;
	struct attach_upatch_script	script;
	struct attach_plan		plan;
	char				payload_hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	/* The script ran, whether or not it returned a plan. */
	bool				ran;
};

/*
 * The plan the attach script of the loaded upatch name returns now, read
 * and run under the register lock as upatch_device_links() runs it, and
 * with a recorder the dumps of that run, those of a script that fails
 * among them. The errors of upatch_device_links(), and -ENODATA for a
 * upatch without a script. upatch_planned_free() releases what was read
 * either way.
 */
int upatch_plan_read(const char *name, struct attach_recorder *recorder,
		     struct upatch_planned *planned);
void upatch_planned_free(struct upatch_planned *planned);

/*
 * How many of the files the labels of the plan name are without a bit of
 * theirs, a file counted once for each path or pattern that names it. A
 * path that names no file adds none, and neither does a pattern whose
 * directory is not there. -errno for a file or a directory that cannot
 * be read.
 */
int upatch_labels_lacking(const struct attach_plan *plan, __u32 *lacking);

/*
 * One object of a row: program, section, ifindex, device, state,
 * position and reason, after upatch when with_upatch is set. What a row
 * lacks is null.
 */
void upatch_link_emit_json(struct json_emit *e,
			   const struct upatch_device_link *link,
			   bool with_upatch);

/*
 * The link table of a node as the one document a keepalive's digest is
 * over: the schema shirudo.attach/1 and, under links, each row with its
 * upatch, in the order of the walk. *attached counts the rows a pin
 * holds and *missing the rows a plan names without one.
 */
void upatch_link_table_emit(struct json_emit *e,
			    const struct upatch_link_table *table,
			    __u64 *attached, __u64 *missing);

#endif /* SHIRUDO_UTIL_UPATCH_VERIFY_H */

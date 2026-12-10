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
 * Adds the tcx programs of the upatch name to members, with what each
 * signed about its order: u is open and verified, and specs are its
 * program specs. 0 or a negative errno.
 */
int upatch_tcx_orders(struct tcx_members *members, const char *name,
		      const struct upatch *u, const struct prog_spec *specs);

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
 * which the check runs, and its pinned device links: a device the plan
 * names that does not run the program, and why; a device that runs it
 * and that the plan does not name; with dev NULL, a script that failed,
 * so that there is no plan to compare.
 * skipped: a device the plan names with on_refusal "skip" that refuses
 * the program, and why: the device shows the reason, or the set holds
 * its driver's refusal of that program. That is the plan applied, so it
 * is no difference; without either the device counts as uncovered.
 * away: a link whose device is in another network namespace, with the
 * index it has there. No plan names that device and the link stays, so
 * it is no difference either.
 * uncovered_binary: a file a upatch labels or probes that runs without
 * it, and why, a upatch boot restore left out for its file included.
 */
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
	int			(*uncovered_binary)(const char *name,
						    const char *path,
						    const char *why, void *ctx);
	void			*uncovered_binary_ctx;
	int			nr_changed;
	int			nr_lost;
	int			nr_uncovered;
	int			nr_skipped;
	int			nr_away;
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

#endif /* SHIRUDO_UTIL_UPATCH_VERIFY_H */

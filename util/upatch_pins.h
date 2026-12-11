/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What the pin directory of a loaded upatch holds.
 */

#ifndef SHIRUDO_UTIL_UPATCH_PINS_H
#define SHIRUDO_UTIL_UPATCH_PINS_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/types.h>
#include <shirudo/upatch.h>

struct upatch_pins {
	bool	has_link;
	__u32	nr_links;
	__u32	first_link;
	__u32	last_link;
	/* The pins that keep loaded the programs its plan places. */
	__u32	nr_dev_progs;
	/* Those among them of the programs that go into files. */
	__u32	nr_file_progs;
	/* The one of the lowest program index, and its name in the directory. */
	__u32	first_dev_prog;
	char	first_dev_pin[32];
};

void upatch_pins_note(struct upatch_pins *pins, const char *entry);
bool upatch_pins_loaded(const struct upatch_pins *pins);

/*
 * Whether the pins are the links of a upatch of nr_attach programs, none
 * of them a device program.
 */
bool upatch_pins_complete(const struct upatch_pins *pins, __u32 nr_attach);

/*
 * 0, or a negative errno; -ENOENT when the upatch has no pin directory.
 * On an error out holds no pins, whatever was read before it.
 */
int upatch_pins_read(const char *name, struct upatch_pins *out);

/*
 * By name alone, so a caller without the task mark adds no denied
 * BPF_OBJ_GET to the tamper counters. 1 when loaded, 0 when not or
 * without a pin directory, -errno when the directory cannot be read.
 */
int upatch_loaded_pins(const char *name);

/*
 * 1 when the upatch has its pin directory, loaded or part way there, 0
 * when it has none, otherwise -errno: a pin directory that cannot be
 * looked at may hold a link, so it is never taken for none.
 */
int upatch_pinned(const char *name);

/*
 * Calls cb for each link_<n> pin, in directory order, and stops at the
 * first nonzero return, which it returns; -errno when a read of the
 * directory fails.
 */
int upatch_each_link(const char *name,
		     int (*cb)(__u32 index, const char *pin, void *ctx),
		     void *ctx);

/*
 * The same for each pin of a device program, with the program's index and
 * the enum bpf_prog_type of the program a pin of that name holds.
 */
int upatch_each_dev_prog(const char *name,
			 int (*cb)(__u32 index, __u32 type, const char *pin,
				   void *ctx),
			 void *ctx);

#define UPATCH_PROBE_ID_LEN	16

/*
 * The name of the pin of a link into a file says what the kernel does not
 * report of the link: which link of a plan it is, by upatch_probe_id(),
 * and which file it is in, by the device and inode numbers of a stat.
 */
struct upatch_probe_pin {
	__u8	id[UPATCH_PROBE_ID_LEN];
	__u64	dev;
	__u64	ino;
};

/* The pin of such a link of name: 0 or -ENAMETOOLONG. */
int upatch_probe_link_pin(char *out, size_t cap, const char *name,
			  const struct upatch_probe_pin *named);

/*
 * Calls cb for each pin of a link into a file, as upatch_each_link() does
 * for the numbered ones. A name that upatch_probe_link_pin() does not
 * write is no such pin.
 */
int upatch_each_probe_link(const char *name,
			   int (*cb)(const struct upatch_probe_pin *named,
				     const char *pin, void *ctx),
			   void *ctx);

/* Numbered link index in the pin directory dir: 0 or -ENAMETOOLONG. */
int upatch_link_pin(char *out, size_t cap, const char *dir, __u32 index);

/*
 * The pin that keeps program index of name loaded, which is named for the
 * program's attach kind: 0, -EINVAL for a kind no plan places, or
 * -ENAMETOOLONG.
 */
int upatch_dev_prog_pin(char *out, size_t cap, const char *name, __u32 kind,
			__u32 index);

/*
 * The fd of device program index pinned for name, its id in *id, or
 * -errno; -ESTALE when the pin holds a program of another type than the
 * kind's.
 */
int upatch_dev_prog_open(const char *name, __u32 kind, __u32 index, __u32 *id);

/* The same two for the pin first_dev_pin names; -ENOENT without one. */
int upatch_first_dev_prog_pin(char *out, size_t cap, const char *name,
			      const struct upatch_pins *pins);
int upatch_first_dev_prog_open(const char *name,
			       const struct upatch_pins *pins, __u32 *id);

/*
 * The payload hash a load set on the pin directory of name: 0,
 * -ENAMETOOLONG, -EINVAL when it is not a hash, or the -errno of the read.
 */
int upatch_pin_payload(const char *name, __u8 out[UPATCH_PAYLOAD_HASH_LEN]);

/*
 * The path a load recorded for the first uprobe or uretprobe program of
 * name, a string in out: 0, -ENAMETOOLONG, -ENODATA when the upatch has
 * none, -EINVAL for a NUL in it, -ERANGE when it does not fit in cap, or
 * the -errno of the read.
 */
int upatch_pin_uprobe_path(const char *name, char *out, size_t cap);

/*
 * Calls cb with the name of each upatch that has a pin directory, in the
 * order of the names, and stops at the first nonzero return, which it
 * returns. No directory at all is 0, any other failure to read it -errno,
 * before any call.
 */
int upatch_each_pinned(int (*cb)(const char *name, void *ctx), void *ctx);

#endif /* SHIRUDO_UTIL_UPATCH_PINS_H */

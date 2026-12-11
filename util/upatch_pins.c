// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What the pin directory of a loaded upatch holds.
 */

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <linux/bpf.h>

#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "hex.h"
#include "malloc.h"
#include "paths.h"
#include "upatch.h"
#include "upatch_pins.h"

static bool pin_index(const char *entry, const char *prefix, __u32 *out)
{
	__u64 value;

	entry = str_after_prefix(entry, prefix);
	if (!entry)
		return false;
	if (entry[0] == '0' && entry[1])
		return false;
	if (parse_u64(entry, strlen(entry), UINT32_MAX, &value))
		return false;
	*out = (__u32)value;
	return true;
}

/*
 * A program a plan places stays loaded by a pin named for what it attaches
 * to: a device program, or one that goes into files.
 */
struct dev_prog_pin {
	const char		*prefix;
	enum bpf_prog_type	type;
};

static const struct dev_prog_pin xdp_prog_pin = {
	XDP_PROG_PIN_PREFIX, BPF_PROG_TYPE_XDP,
};

static const struct dev_prog_pin tcx_prog_pin = {
	TCX_PROG_PIN_PREFIX, BPF_PROG_TYPE_SCHED_CLS,
};

static const struct dev_prog_pin uprobe_prog_pin = {
	UPROBE_PROG_PIN_PREFIX, BPF_PROG_TYPE_KPROBE,
};

static const struct dev_prog_pin * const dev_prog_pins[] = {
	&xdp_prog_pin, &tcx_prog_pin, &uprobe_prog_pin,
};

static const struct dev_prog_pin *dev_prog_pin_of(__u32 kind)
{
	if (kind == UPATCH_ATTACH_XDP)
		return &xdp_prog_pin;
	if (kind_is_uprobe_plan(kind))
		return &uprobe_prog_pin;
	return kind_is_tcx(kind) ? &tcx_prog_pin : NULL;
}

static const struct dev_prog_pin *dev_prog_pin_named(const char *entry,
						     __u32 *index)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(dev_prog_pins); i++) {
		if (pin_index(entry, dev_prog_pins[i]->prefix, index))
			return dev_prog_pins[i];
	}
	return NULL;
}

static void note_dev_prog(struct upatch_pins *pins, const char *entry,
			  __u32 index)
{
	pins->nr_dev_progs++;
	if (pins->nr_dev_progs > 1 && index >= pins->first_dev_prog)
		return;
	/* A prefix and the digits of a __u32 fit. */
	if (strscpy(pins->first_dev_pin, entry, sizeof(pins->first_dev_pin)) < 0)
		return;
	pins->first_dev_prog = index;
}

void upatch_pins_note(struct upatch_pins *pins, const char *entry)
{
	__u32 index;

	if (!strcmp(entry, "link")) {
		pins->has_link = true;
	} else if (pin_index(entry, LINK_PIN_PREFIX, &index)) {
		if (!pins->nr_links || index < pins->first_link)
			pins->first_link = index;
		if (!pins->nr_links || index > pins->last_link)
			pins->last_link = index;
		pins->nr_links++;
	} else {
		const struct dev_prog_pin *pin = dev_prog_pin_named(entry, &index);

		if (pin == &uprobe_prog_pin)
			pins->nr_file_progs++;
		if (pin)
			note_dev_prog(pins, entry, index);
	}
}

/*
 * Only link_0 stands for the numbered links: a upatch without a device
 * program that has lost it must still read as not loaded, where restore
 * calls that tampering. The link pins of a device program come and go
 * with devices, so its program pin says it is loaded.
 */
bool upatch_pins_loaded(const struct upatch_pins *pins)
{
	return pins->has_link || (pins->nr_links && !pins->first_link) ||
	       pins->nr_dev_progs;
}

bool upatch_pins_complete(const struct upatch_pins *pins, __u32 nr_attach)
{
	if (!nr_attach)
		return true;
	if (nr_attach == 1)
		return pins->has_link;
	return pins->nr_links == nr_attach && !pins->first_link &&
	       pins->last_link == nr_attach - 1;
}

int upatch_pins_read(const char *name, struct upatch_pins *out)
{
	struct upatch_pins pins = {};
	char dir[PATH_MAX];
	struct dirent *e;
	int ret = 0;
	DIR *d;

	memset(out, 0, sizeof(*out));
	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	d = opendir(dir);
	if (!d)
		return -errno;
	errno = 0;
	while ((e = readdir(d))) {
		upatch_pins_note(&pins, e->d_name);
		errno = 0;
	}
	if (errno)
		ret = -errno;
	else
		*out = pins;
	closedir(d);
	return ret;
}

int upatch_loaded_pins(const char *name)
{
	struct upatch_pins pins;
	int ret;

	ret = upatch_pins_read(name, &pins);
	if (ret == -ENOENT)
		return 0;
	if (ret)
		return ret;
	return upatch_pins_loaded(&pins);
}

int upatch_pinned(const char *name)
{
	char dir[PATH_MAX];
	struct stat st;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	if (stat(dir, &st) == 0)
		return 1;
	return errno == ENOENT ? 0 : -errno;
}

/* Calls cb for each entry of the pin directory until one returns nonzero. */
static int each_entry(const char *name,
		      int (*cb)(const char *entry, const char *pin, void *ctx),
		      void *ctx)
{
	char dir[PATH_MAX], pin[PATH_MAX + NAME_MAX + 2];
	struct dirent *e;
	int ret = 0;
	DIR *d;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	d = opendir(dir);
	if (!d)
		return -errno;
	errno = 0;
	while (!ret && (e = readdir(d))) {
		if (strsprintf(pin, sizeof(pin), "%s/%s", dir, e->d_name) < 0)
			ret = -ENAMETOOLONG;
		else
			ret = cb(e->d_name, pin, ctx);
		errno = 0;
	}
	if (!e && errno && !ret)
		ret = -errno;
	closedir(d);
	return ret;
}

struct link_walk {
	int	(*cb)(__u32 index, const char *pin, void *ctx);
	void	*ctx;
};

static int link_entry(const char *entry, const char *pin, void *ctx)
{
	struct link_walk *w = ctx;
	__u32 index;

	if (!pin_index(entry, LINK_PIN_PREFIX, &index))
		return 0;
	return w->cb(index, pin, w->ctx);
}

int upatch_each_link(const char *name,
		     int (*cb)(__u32 index, const char *pin, void *ctx),
		     void *ctx)
{
	struct link_walk w = { .cb = cb, .ctx = ctx };

	return each_entry(name, link_entry, &w);
}

struct dev_prog_walk {
	int	(*cb)(__u32 index, __u32 type, const char *pin, void *ctx);
	void	*ctx;
};

static int dev_prog_entry(const char *entry, const char *pin, void *ctx)
{
	const struct dev_prog_pin *named;
	struct dev_prog_walk *w = ctx;
	__u32 index;

	named = dev_prog_pin_named(entry, &index);
	return named ? w->cb(index, named->type, pin, w->ctx) : 0;
}

int upatch_each_dev_prog(const char *name,
			 int (*cb)(__u32 index, __u32 type, const char *pin,
				   void *ctx),
			 void *ctx)
{
	struct dev_prog_walk w = { .cb = cb, .ctx = ctx };

	return each_entry(name, dev_prog_entry, &w);
}

int upatch_link_pin(char *out, size_t cap, const char *dir, __u32 index)
{
	return strsprintf(out, cap, "%s/" LINK_PIN_PREFIX "%u", dir, index) < 0 ?
	       -ENAMETOOLONG : 0;
}

/* Whether the len bytes at s are one hexadecimal number as "%llx" prints it. */
static bool hex_number(const char *s, size_t len, __u64 *out)
{
	return len && len <= 16 && (s[0] != '0' || len == 1) && hex_is_lower(s, len) &&
	       !parse_x64(s, len, UINT64_MAX, out);
}

/* "<id>_<dev>_<ino>", the id in 32 digits, as upatch_probe_link_pin() writes it. */
static bool probe_pin_named(const char *entry, struct upatch_probe_pin *named)
{
	char id[2 * sizeof(named->id) + 1];
	const char *rest, *ino;

	rest = str_after_prefix(entry, UPROBE_LINK_PIN_PREFIX);
	if (!rest || !hex_is_lower(rest, sizeof(id) - 1) || rest[sizeof(id) - 1] != '_')
		return false;
	memcpy(id, rest, sizeof(id) - 1);
	id[sizeof(id) - 1] = '\0';
	if (hex_decode(id, named->id, sizeof(named->id)))
		return false;
	rest += sizeof(id);
	ino = strchr(rest, '_');
	return ino && hex_number(rest, (size_t)(ino - rest), &named->dev) &&
	       hex_number(ino + 1, strlen(ino + 1), &named->ino);
}

int upatch_probe_link_pin(char *out, size_t cap, const char *name,
			  const struct upatch_probe_pin *named)
{
	char entry[sizeof(UPROBE_LINK_PIN_PREFIX) + 2 * sizeof(named->id) + 2 * 17];
	char id[2 * sizeof(named->id) + 1];

	hex_encode(named->id, sizeof(named->id), id);
	if (strsprintf(entry, sizeof(entry), UPROBE_LINK_PIN_PREFIX "%s_%llx_%llx", id,
		       named->dev, named->ino) < 0 ||
	    upatch_pin_path(out, cap, name, entry, NULL))
		return -ENAMETOOLONG;
	return 0;
}

struct probe_link_walk {
	int	(*cb)(const struct upatch_probe_pin *named, const char *pin, void *ctx);
	void	*ctx;
};

static int probe_link_entry(const char *entry, const char *pin, void *ctx)
{
	struct probe_link_walk *w = ctx;
	struct upatch_probe_pin named;

	return probe_pin_named(entry, &named) ? w->cb(&named, pin, w->ctx) : 0;
}

int upatch_each_probe_link(const char *name,
			   int (*cb)(const struct upatch_probe_pin *named,
				     const char *pin, void *ctx),
			   void *ctx)
{
	struct probe_link_walk w = { .cb = cb, .ctx = ctx };

	return each_entry(name, probe_link_entry, &w);
}

int upatch_dev_prog_pin(char *out, size_t cap, const char *name, __u32 kind,
			__u32 index)
{
	const struct dev_prog_pin *named = dev_prog_pin_of(kind);
	char entry[32];

	if (!named)
		return -EINVAL;
	if (strsprintf(entry, sizeof(entry), "%s%u", named->prefix, index) < 0 ||
	    upatch_pin_path(out, cap, name, entry, NULL))
		return -ENAMETOOLONG;
	return 0;
}

static int dev_prog_open(const char *pin, enum bpf_prog_type type, __u32 *id)
{
	struct bpf_prog_info info = {};
	__u32 len = sizeof(info);
	int fd, ret;

	fd = bpf_obj_get(pin);
	if (fd < 0)
		return -errno;
	ret = bpf_prog_get_info_by_fd(fd, &info, &len);
	if (!ret && info.type != type)
		ret = -ESTALE;
	if (ret) {
		close(fd);
		return ret;
	}
	*id = info.id;
	return fd;
}

int upatch_dev_prog_open(const char *name, __u32 kind, __u32 index, __u32 *id)
{
	const struct dev_prog_pin *named = dev_prog_pin_of(kind);
	char pin[PATH_MAX];
	int ret;

	ret = upatch_dev_prog_pin(pin, sizeof(pin), name, kind, index);
	return ret ? ret : dev_prog_open(pin, named->type, id);
}

int upatch_first_dev_prog_pin(char *out, size_t cap, const char *name,
			      const struct upatch_pins *pins)
{
	if (!pins->nr_dev_progs)
		return -ENOENT;
	return upatch_pin_path(out, cap, name, pins->first_dev_pin, NULL) ?
	       -ENAMETOOLONG : 0;
}

int upatch_first_dev_prog_open(const char *name,
			       const struct upatch_pins *pins, __u32 *id)
{
	const struct dev_prog_pin *named;
	char pin[PATH_MAX];
	__u32 index;
	int ret;

	ret = upatch_first_dev_prog_pin(pin, sizeof(pin), name, pins);
	if (ret)
		return ret;
	named = dev_prog_pin_named(pins->first_dev_pin, &index);
	return named ? dev_prog_open(pin, named->type, id) : -ENOENT;
}

int upatch_pin_payload(const char *name, __u8 out[UPATCH_PAYLOAD_HASH_LEN])
{
	char dir[PATH_MAX];
	ssize_t n;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	n = getxattr(dir, XATTR_PAYLOAD, out, UPATCH_PAYLOAD_HASH_LEN);
	if (n < 0)
		return -errno;
	return n == UPATCH_PAYLOAD_HASH_LEN ? 0 : -EINVAL;
}

int upatch_pin_uprobe_path(const char *name, char *out, size_t cap)
{
	char dir[PATH_MAX];
	ssize_t n;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	n = getxattr(dir, XATTR_UPROBE_PATH, out, cap - 1);
	if (n < 0)
		return -errno;
	return span_to_str(out, cap, out, (size_t)n);
}

struct pinned_names {
	char	(*names)[UPATCH_NAME_MAX + 1];
	size_t	nr;
	size_t	room;
};

static int pinned_names_grow(struct pinned_names *set)
{
	size_t room = set->room ? set->room * 2 : 16;
	void *grown;

	if (set->nr < set->room)
		return 0;
	grown = xreallocarray(set->names, set->room, room, sizeof(*set->names));
	if (!grown)
		return -ENOMEM;
	set->names = grown;
	set->room = room;
	return 0;
}

static int name_compare(const void *a, const void *b)
{
	return strcmp(a, b);
}

static int pinned_names_read(struct pinned_names *set)
{
	struct dirent *e;
	int ret = 0;
	DIR *d;

	d = opendir(BPFFS_UPATCHES_DIR);
	if (!d)
		return errno == ENOENT ? 0 : -errno;
	errno = 0;
	while (!ret && (e = readdir(d))) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		ret = pinned_names_grow(set);
		if (!ret && !upatch_name_from_bpffs(set->names[set->nr],
						    sizeof(*set->names),
						    e->d_name))
			set->nr++;
		errno = 0;
	}
	if (!e && errno && !ret)
		ret = -errno;
	closedir(d);
	if (!ret && set->nr)
		qsort(set->names, set->nr, sizeof(*set->names), name_compare);
	return ret;
}

int upatch_each_pinned(int (*cb)(const char *name, void *ctx), void *ctx)
{
	struct pinned_names set = {};
	size_t i;
	int ret;

	ret = pinned_names_read(&set);
	for (i = 0; !ret && i < set.nr; i++)
		ret = cb(set.names[i], ctx);
	xfree(set.names, set.room * sizeof(*set.names));
	return ret;
}

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The links of a plan that go into files: the files their paths name, the
 * pins that hold them, and what the two say of each link.
 */

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <linux/bpf.h>

#include <shirudo/byteorder.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "attach.h"
#include "crypto.h"
#include "elf_target.h"
#include "io.h"
#include "malloc.h"
#include "upatch.h"
#include "upatch_pins.h"
#include "upatch_probes.h"

const char *probe_attach_strerror(int err)
{
	switch (err) {
	case PROBE_ERR_SITE:
		return "the file does not hold what the link expects at its offset";
	case PROBE_ERR_REFUSED:
		return "the kernel takes no probe at the offset";
	case PROBE_ERR_OVERLAY:
		return "the file is on overlayfs, where the first write takes it out of its probes";
	default:
		return strerror(-err);
	}
}

int probe_attach_errno(int err)
{
	switch (err) {
	case PROBE_ERR_SITE:
		return -ESTALE;
	case PROBE_ERR_REFUSED:
		return -EINVAL;
	case PROBE_ERR_OVERLAY:
		return -EMEDIUMTYPE;
	default:
		return err;
	}
}

int upatch_probe_id(const struct attach_probe *probe, __u8 id[UPATCH_PROBE_ID_LEN])
{
	static const char tag[] = "shirudo-uprobe-link";
	__u8 buf[sizeof(tag) + 4 * sizeof(__be32) + 1 + sizeof(probe->build_id) +
		 sizeof(probe->file)];
	size_t len = strlen(probe->file), at = sizeof(tag);
	__u8 digest[32];
	int ret;

	memcpy(buf, tag, sizeof(tag));
	put_be32(buf + at, probe->program);
	at += sizeof(__be32);
	put_be32(buf + at, probe->offset);
	at += sizeof(__be32);
	put_be32(buf + at, (__u32)(probe->cookie >> 32));
	at += sizeof(__be32);
	put_be32(buf + at, (__u32)probe->cookie);
	at += sizeof(__be32);
	buf[at++] = (__u8)probe->build_id_len;
	memcpy(buf + at, probe->build_id, probe->build_id_len);
	at += probe->build_id_len;
	memcpy(buf + at, probe->file, len);
	ret = sha256_buffer(buf, at + len, digest);
	if (!ret)
		memcpy(id, digest, UPATCH_PROBE_ID_LEN);
	return ret;
}

struct pins_scan {
	struct probe_pins	*pins;
	const __u32		*prog_ids;
	__u32			nr_progs;
};

static bool link_is_plain_uprobe(const struct bpf_link_info *info)
{
	return info->type == BPF_LINK_TYPE_PERF_EVENT &&
	       (info->perf_event.type == BPF_PERF_EVENT_UPROBE ||
		info->perf_event.type == BPF_PERF_EVENT_URETPROBE) &&
	       !info->perf_event.uprobe.ref_ctr_offset;
}

static int scan_probe_pin(const struct upatch_probe_pin *named, const char *pin,
			  void *ctx)
{
	struct bpf_link_info info = {};
	struct pins_scan *scan = ctx;
	struct probe_pinned *grown, *p;
	__u32 len = sizeof(info), i;
	int fd, ret;

	fd = bpf_obj_get(pin);
	if (fd < 0)
		return -errno;
	ret = bpf_link_get_info_by_fd(fd, &info, &len) ? -errno : 0;
	close(fd);
	if (ret)
		return ret;
	if (scan->pins->nr == UINT32_MAX)
		return -EOVERFLOW;
	grown = xreallocarray(scan->pins->links, scan->pins->nr,
			      (size_t)scan->pins->nr + 1, sizeof(*grown));
	if (!grown)
		return -ENOMEM;
	scan->pins->links = grown;
	p = &grown[scan->pins->nr++];
	*p = (struct probe_pinned){ .named = *named, .program = UINT32_MAX };
	if (!link_is_plain_uprobe(&info))
		return 0;
	p->retprobe = info.perf_event.type == BPF_PERF_EVENT_URETPROBE;
	p->offset = info.perf_event.uprobe.offset;
	p->cookie = info.perf_event.uprobe.cookie;
	for (i = 0; i < scan->nr_progs; i++) {
		if (scan->prog_ids[i] && scan->prog_ids[i] == info.prog_id)
			p->program = i;
	}
	return 0;
}

static int pinned_compare(const void *a, const void *b)
{
	const struct upatch_probe_pin *x = &((const struct probe_pinned *)a)->named;
	const struct upatch_probe_pin *y = &((const struct probe_pinned *)b)->named;
	int order = memcmp(x->id, y->id, sizeof(x->id));

	if (order)
		return order;
	if (x->dev != y->dev)
		return x->dev < y->dev ? -1 : 1;
	return x->ino < y->ino ? -1 : x->ino > y->ino;
}

int upatch_probe_pins(const char *name, const struct prog_spec *specs,
		      __u32 nr_progs, struct probe_pins *pins)
{
	struct pins_scan scan = { .pins = pins, .nr_progs = nr_progs };
	__u32 *prog_ids;
	int ret = 0;
	__u32 i;

	*pins = (struct probe_pins){};
	prog_ids = xcalloc(nr_progs, sizeof(*prog_ids));
	if (!prog_ids)
		return -ENOMEM;
	for (i = 0; i < nr_progs && !ret; i++) {
		int fd;

		if (!kind_is_uprobe_plan(specs[i].kind))
			continue;
		fd = upatch_dev_prog_open(name, specs[i].kind, i, &prog_ids[i]);
		if (fd < 0)
			ret = fd;
		else
			close(fd);
	}
	scan.prog_ids = prog_ids;
	if (!ret)
		ret = upatch_each_probe_link(name, scan_probe_pin, &scan);
	xfree(prog_ids, size_mul(nr_progs, sizeof(*prog_ids)));
	/* A directory gives its entries in an order of its own. */
	if (pins->nr)
		qsort(pins->links, pins->nr, sizeof(*pins->links), pinned_compare);
	return ret;
}

void probe_pins_free(struct probe_pins *pins)
{
	xfree(pins->links, size_mul(pins->nr, sizeof(*pins->links)));
	*pins = (struct probe_pins){};
}

static void probe_file_read(struct probe_file *file, int root_fd, const char *path)
{
	struct stat st;
	int ret;

	*file = (struct probe_file){ .path = path };
	file->fd = elf_target_open(root_fd, path, &st);
	if (file->fd < 0)
		return;
	ret = on_overlayfs(file->fd);
	if (ret < 0) {
		close(file->fd);
		file->fd = ret;
		return;
	}
	file->overlay = ret;
	file->dev = st.st_dev;
	file->ino = st.st_ino;
	file->size = (__u64)st.st_size;
	ret = elf_build_id_fd(file->fd, file->build_id, &file->build_id_len);
	if (ret) {
		file->build_id_len = 0;
		if (ret == -EACCES || ret == -EPERM)
			file->read_err = ret;
	}
}

/* The list has room for a file of each link, so no entry moves. */
static const struct probe_file *probe_file_of(struct upatch_probes *probes,
					      int root_fd, const char *path)
{
	__u32 i;

	for (i = 0; i < probes->nr_files; i++) {
		if (!strcmp(probes->files[i].path, path))
			return &probes->files[i];
	}
	probe_file_read(&probes->files[probes->nr_files], root_fd, path);
	return &probes->files[probes->nr_files++];
}

static int probe_file_holds(const struct probe_file *file,
			    const struct attach_probe *probe)
{
	if (file->fd < 0)
		return file->fd;
	if (file->read_err)
		return file->read_err;
	if (file->build_id_len != probe->build_id_len ||
	    memcmp(file->build_id, probe->build_id, probe->build_id_len))
		return -ESTALE;
	return 0;
}

int probe_site_fits(const struct attach_probe *probe, const struct probe_file *file)
{
	__u8 found[ATTACH_PROBE_EXPECT_MAX];
	ssize_t n;

	if (probe->offset >= file->size)
		return PROBE_ERR_SITE;
	if (!probe->expect_len)
		return 0;
	n = pread(file->fd, found, probe->expect_len, probe->offset);
	if (n < 0)
		return -errno;
	return (size_t)n == probe->expect_len && !memcmp(found, probe->expect, (size_t)n) ?
	       0 : PROBE_ERR_SITE;
}

static bool pin_is(const struct probe_pinned *pinned, const struct probe_status *st,
		   const struct attach_probe *probe, bool retprobe)
{
	return !memcmp(pinned->named.id, st->id, sizeof(st->id)) &&
	       pinned->program == probe->program && pinned->offset == probe->offset &&
	       pinned->cookie == probe->cookie && pinned->retprobe == retprobe;
}

static const char *file_reason(const struct probe_file *file, int err)
{
	if (err == -ENOENT || err == -ENOTDIR)
		return "its file is absent";
	if (err != -ESTALE)
		return "its file cannot be read";
	return file->fd < 0 ? "its path names no regular file" :
			      "its file is of another build";
}

/* Why a file of the link's build takes no link, where that shows without the kernel. */
static const char *file_refusal(const struct attach_probe *probe,
				const struct probe_file *file)
{
	if (file->overlay)
		return "its file is on overlayfs";
	if (probe_site_fits(probe, file) == PROBE_ERR_SITE)
		return "its file does not hold what the link expects at its offset";
	return NULL;
}

static int probe_compare_one(struct upatch_probes *probes, int root_fd,
			     const struct attach_probe *probe, bool retprobe,
			     struct probe_status *st)
{
	bool here = false, held = false;
	const char *refusal;
	int ret;
	__u32 i;

	ret = upatch_probe_id(probe, st->id);
	if (ret)
		return ret;
	st->file = probe_file_of(probes, root_fd, probe->file);
	st->file_err = probe_file_holds(st->file, probe);
	for (i = 0; i < probes->pins.nr; i++) {
		const struct probe_pinned *pinned = &probes->pins.links[i];

		if (!pin_is(pinned, st, probe, retprobe))
			continue;
		probes->planned[i] = true;
		held = true;
		if (!st->file_err && pinned->named.dev == st->file->dev &&
		    pinned->named.ino == st->file->ino)
			here = true;
	}
	if (st->file_err ? held : here) {
		st->state = UPATCH_LINK_ATTACHED;
		return 0;
	}
	st->state = UPATCH_LINK_PENDING;
	if (!st->file_err) {
		st->to_attach = true;
		st->reason = "not attached";
		refusal = file_refusal(probe, st->file);
		if (refusal) {
			st->state = probe->skip_refused ? UPATCH_LINK_SKIPPED :
							  UPATCH_LINK_REFUSED;
			st->reason = refusal;
		}
		return 0;
	}
	st->reason = file_reason(st->file, st->file_err);
	if (probe->skip_refused && (st->file_err == -ENOENT || st->file_err == -ENOTDIR ||
				    st->file_err == -ESTALE))
		st->state = UPATCH_LINK_SKIPPED;
	return 0;
}

int upatch_probes_compare(int root_fd, const struct attach_plan *plan,
			  const struct prog_spec *specs,
			  struct probe_pins *pins, struct upatch_probes *out)
{
	int ret = 0;
	__u32 i;

	*out = (struct upatch_probes){ .pins = *pins, .nr_status = plan->nr_probes };
	*pins = (struct probe_pins){};
	out->files = xcalloc(plan->nr_probes, sizeof(*out->files));
	out->status = xcalloc(plan->nr_probes, sizeof(*out->status));
	out->planned = xcalloc(out->pins.nr, sizeof(*out->planned));
	if (!out->files || !out->status || !out->planned)
		return -ENOMEM;
	for (i = 0; i < plan->nr_probes && !ret; i++) {
		const struct attach_probe *probe = &plan->probes[i];
		__u32 kind = specs[probe->program].kind;

		ret = probe_compare_one(out, root_fd, probe,
					kind == UPATCH_ATTACH_URETPROBE_PLAN, &out->status[i]);
	}
	return ret;
}

int upatch_probes_read(const char *name, const struct prog_spec *specs,
		       __u32 nr_progs, const struct attach_plan *plan,
		       struct upatch_probes *out)
{
	struct probe_pins pins;
	int ret;

	*out = (struct upatch_probes){};
	ret = upatch_probe_pins(name, specs, nr_progs, &pins);
	if (!ret)
		ret = upatch_probes_compare(-1, plan, specs, &pins, out);
	probe_pins_free(&pins);
	return ret;
}

void upatch_probes_free(struct upatch_probes *probes)
{
	__u32 i;

	for (i = 0; i < probes->nr_files; i++) {
		if (probes->files[i].fd >= 0)
			close(probes->files[i].fd);
	}
	xfree(probes->files, size_mul(probes->nr_status, sizeof(*probes->files)));
	xfree(probes->status, size_mul(probes->nr_status, sizeof(*probes->status)));
	xfree(probes->planned, size_mul(probes->pins.nr, sizeof(*probes->planned)));
	probe_pins_free(&probes->pins);
	*probes = (struct upatch_probes){};
}

bool upatch_probes_applied(const struct upatch_probes *probes)
{
	__u32 i;

	for (i = 0; i < probes->nr_status; i++) {
		if (probes->status[i].to_attach)
			return false;
	}
	for (i = 0; i < probes->pins.nr; i++) {
		if (!probes->planned[i])
			return false;
	}
	return true;
}

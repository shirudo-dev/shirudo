// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Whether the archive of a loaded upatch is still what was loaded.
 */

#include <errno.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <linux/bpf.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "attach.h"
#include "chain.h"
#include "eventlog.h"
#include "hex.h"
#include "java_agent.h"
#include "json.h"
#include "keyring.h"
#include "keys.h"
#include "malloc.h"
#include "measured.h"
#include "paths.h"
#include "seal.h"
#include "tcx.h"
#include "upatch.h"
#include "upatch_files.h"
#include "upatch_maps.h"
#include "upatch_pins.h"
#include "upatch_probes.h"
#include "upatch_resolve.h"
#include "upatch_verify.h"
#include "xdp.h"

static int stale_unless_resources(int err)
{
	return err == -ENOMEM || err == -EMFILE || err == -ENFILE ? err : -ESTALE;
}

int upatch_payload_digest(const struct upatch *u,
			  __u8 out[UPATCH_PAYLOAD_HASH_LEN])
{
	return sha256_2(upatch_loader(u), u->hdr.loader_insns_len,
			upatch_data(u), u->hdr.data_len, out);
}

static bool java_sections_complete(const struct upatch *u)
{
	__u32 len;

	if (u->hdr.type != UPATCH_TYPE_JAVA ||
	    upatch_signed_type(u) != UPATCH_TYPE_JAVA || !upatch_name_signed(u))
		return false;
	if (upatch_is_unload(u))
		return upatch_signed_unload_payload(u);
	return upatch_signed_jar(u, &len);
}

/*
 * The kernel trusts a BPF signer only through the .bpf keyring, so a
 * Java signer has to be there too. Activation already refuses a set the
 * ring does not hold; this keeps the Java check from resting on that.
 */
static int signer_enrolled(const struct trusted_set *set,
			   const __u8 fingerprint[32])
{
	const struct trusted_cert *member;
	key_serial_t ring;
	const __u8 *der;
	size_t len;
	int ret;

	ring = keyring_bpf_serial();
	if (ring < 0)
		return ring;
	member = keys_member(set, fingerprint);
	if (!member)
		return -EKEYREJECTED;
	ret = keys_cert_der(member, &der, &len);
	if (!ret)
		ret = keyring_holds_cert(ring, der, len);
	if (ret < 0)
		return ret;
	return ret ? 0 : -EKEYREJECTED;
}

static int java_signature_verify(const struct upatch *u)
{
	struct trusted_set *set;
	__u8 signer[32];
	int ret;

	set = xcalloc(1, sizeof(*set));
	if (!set)
		return -ENOMEM;
	ret = keys_load(RUNTIME_DIR "/keys", KEYS_REVOKED_DIR, true, set);
	if (!ret && !set->n)
		ret = -EKEYREJECTED;
	if (!ret)
		ret = keys_verify_signature(set, upatch_data(u),
					    u->hdr.data_len,
					    upatch_signature(u),
					    u->hdr.signature_len, signer);
	if (!ret)
		ret = signer_enrolled(set, signer);
	xfree(set, sizeof(*set));
	return ret;
}

int java_upatch_verify(const struct upatch *u)
{
	__u8 digest[UPATCH_PAYLOAD_HASH_LEN];
	int ret;

	if (!java_sections_complete(u))
		return -EBADMSG;
	ret = upatch_payload_digest(u, digest);
	if (ret)
		return ret;
	if (memneq_explicit(digest, u->hdr.payload_sha256, sizeof(digest)))
		return -EBADMSG;
	return java_signature_verify(u);
}

int upatch_verify_fd(int fd, const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
		     struct upatch *out)
{
	__u8 digest[UPATCH_PAYLOAD_HASH_LEN];
	int ret;

	ret = upatch_open_fd(fd, out);
	if (ret)
		return stale_unless_resources(ret);
	ret = upatch_payload_digest(out, digest);
	if (!ret && (memneq_explicit(digest, payload, sizeof(digest)) ||
		     memneq_explicit(out->hdr.payload_sha256, payload,
				     sizeof(digest))))
		ret = -ESTALE;
	if (ret)
		upatch_close(out);
	return ret;
}

int upatch_archive_verify(const char *name,
			  const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			  struct upatch *out)
{
	char header_name[UPATCH_NAME_MAX + 1];
	char path[PATH_MAX];
	int fd, ret;

	if (strsprintf(path, sizeof(path), "%s/%s.upatch", UPATCHES_DIR,
		       name) < 0)
		return -ENAMETOOLONG;
	fd = seal_open_read(path);
	if (fd < 0)
		return stale_unless_resources(fd);
	ret = upatch_verify_fd(fd, payload, out);
	close(fd);
	if (ret)
		return ret;
	upatch_header_name(out, header_name);
	if (strcmp(header_name, name) || !upatch_name_signed(out)) {
		upatch_close(out);
		return -ESTALE;
	}
	return 0;
}

static int count_other_link(__u32 index, const char *pin,
			    const struct bpf_link_info *info, void *ctx)
{
	__u32 *found = ctx;

	if (!upatch_link_on_device(info))
		(*found)++;
	return 0;
}

/*
 * The links of a plan come and go with devices and files, so their number
 * says nothing. What cannot change is a program pin for each program a
 * plan places and a link for each other attach program. Link numbers are
 * shared and shift with the devices, so the kernel says which links are
 * which.
 */
static int device_upatch_complete(const char *name,
				  const struct prog_spec *specs,
				  __u32 nr_progs, __u32 nr_attach)
{
	__u32 i, nr_device = 0, found = 0;
	char pin[PATH_MAX];
	struct stat st;
	int ret;

	for (i = 0; i < nr_progs; i++) {
		if (!kind_is_planned(specs[i].kind))
			continue;
		nr_device++;
		if (upatch_dev_prog_pin(pin, sizeof(pin), name, specs[i].kind, i))
			return -ENAMETOOLONG;
		if (stat(pin, &st))
			return errno == ENOENT ? 0 : -errno;
	}
	if (nr_attach == nr_device)
		return 1;
	ret = upatch_each_link_info(name, count_other_link, &found);
	if (ret)
		return ret;
	return found == nr_attach - nr_device;
}

static int links_complete_specs(const char *name,
				const struct prog_spec *specs, __u32 nr_progs)
{
	struct upatch_pins pins;
	__u32 i, nr_attach = 0;
	bool has_device = false;
	int ret;

	for (i = 0; i < nr_progs; i++) {
		if (specs[i].role == UPATCH_PROG_ROLE_ATTACH)
			nr_attach++;
		if (kind_is_planned(specs[i].kind))
			has_device = true;
	}
	if (has_device)
		return device_upatch_complete(name, specs, nr_progs, nr_attach);
	ret = upatch_pins_read(name, &pins);
	return ret ? ret : upatch_pins_complete(&pins, nr_attach);
}

static int archive_path(const char *name, char path[PATH_MAX])
{
	return strsprintf(path, PATH_MAX, "%s/%s.upatch", UPATCHES_DIR, name) < 0 ?
	       -ENAMETOOLONG : 0;
}

bool upatch_archive_scripted(const char *name)
{
	char path[PATH_MAX];
	struct upatch u;
	bool scripted;

	if (archive_path(name, path) || upatch_open(path, &u))
		return false;
	scripted = upatch_has_attach_script(&u);
	upatch_close(&u);
	return scripted;
}

static int links_complete_as_is(const char *name, const char *path,
				bool *scripted)
{
	struct prog_spec *specs = NULL;
	const void *attach;
	struct upatch u;
	__u32 len;
	int ret;

	*scripted = false;
	ret = upatch_open(path, &u);
	if (ret)
		return stale_unless_resources(ret);
	*scripted = upatch_has_attach_script(&u);
	attach = upatch_signed_attach(&u, &len);
	ret = attach ? prog_specs_parse(attach, len, u.hdr.nr_maps,
					u.hdr.nr_progs, &specs) : -ESTALE;
	if (ret) {
		ret = stale_unless_resources(ret);
		goto out;
	}
	ret = links_complete_specs(name, specs, u.hdr.nr_progs);
	prog_specs_free(specs, u.hdr.nr_progs);
out:
	upatch_close(&u);
	return ret;
}

int upatch_links_complete(const char *name, const char *path)
{
	bool scripted;

	return links_complete_as_is(name, path, &scripted);
}

/* -ESTALE for metadata that does not parse, -ENOMEM; u stays open. */
static int upatch_verified_specs(const struct upatch *u,
				 struct prog_spec **specs)
{
	const void *attach;
	__u32 len;
	int ret;

	attach = upatch_signed_attach(u, &len);
	ret = attach ? prog_specs_parse(attach, len, u->hdr.nr_maps,
					u->hdr.nr_progs, specs) : -ESTALE;
	return !ret || ret == -ENOMEM ? ret : -ESTALE;
}

int upatch_archive_specs(const char *name,
			 const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			 struct upatch *u, struct prog_spec **specs)
{
	int ret;

	ret = upatch_archive_verify(name, payload, u);
	if (ret)
		return ret;
	ret = upatch_verified_specs(u, specs);
	if (ret)
		upatch_close(u);
	return ret;
}

struct device_pins_scan {
	struct attach_pins	*pins;
	const struct prog_spec	*specs;
	/* By program, 0 for one that attaches to no device. */
	__u32			*prog_ids;
	__u32			nr_progs;
	__u32			next;
};

/*
 * Where the device of a link is, as an enum link_place, with the index
 * the link reports in *ifindex. -ESTALE for a link of another hook than
 * the signed section of its program names.
 */
static int device_link_place(const struct bpf_link_info *info, __u32 kind,
			     __u32 *ifindex)
{
	struct xdp_device dev;

	if (kind_is_tcx(kind)) {
		if (info->type != BPF_LINK_TYPE_TCX ||
		    info->tcx.attach_type != (__u32)tcx_attach_type(kind))
			return -ESTALE;
		*ifindex = info->tcx.ifindex;
		return tcx_link_place(*ifindex, tcx_attach_type(kind), info->id);
	}
	if (info->type != BPF_LINK_TYPE_XDP)
		return -ESTALE;
	*ifindex = info->xdp.ifindex;
	return xdp_link_place(*ifindex, info->prog_id, &dev);
}

static int scan_device_pin(__u32 index, const char *pin,
			   const struct bpf_link_info *info, void *ctx)
{
	struct device_pins_scan *scan = ctx;
	__u32 ifindex = 0, i;
	int place;

	if (index == UINT32_MAX)
		return -EOVERFLOW;
	if (index >= scan->next)
		scan->next = index + 1;
	if (!upatch_link_on_device(info))
		return 0;
	for (i = 0; i < scan->nr_progs; i++)
		if (scan->prog_ids[i] && scan->prog_ids[i] == info->prog_id)
			break;
	if (i == scan->nr_progs)
		return -ESTALE;
	place = device_link_place(info, scan->specs[i].kind, &ifindex);
	if (place < 0)
		return place;
	return attach_pins_add(scan->pins, &(struct attach_pinned){
		.pin = index,
		.link_id = info->id,
		.program = i,
		.ifindex = place == LINK_HERE ? ifindex : 0,
		.away = place == LINK_AWAY ? ifindex : 0,
	});
}

int upatch_device_pins(const char *name, const struct prog_spec *specs,
		       __u32 nr_progs, struct attach_pins *pins, __u32 *next)
{
	struct device_pins_scan scan = {
		.pins = pins, .specs = specs, .nr_progs = nr_progs,
	};
	int ret = 0;
	__u32 i;

	*pins = (struct attach_pins){};
	*next = 0;
	scan.prog_ids = xcalloc(nr_progs, sizeof(*scan.prog_ids));
	if (!scan.prog_ids)
		return -ENOMEM;
	for (i = 0; i < nr_progs && !ret; i++) {
		int fd;

		if (!kind_is_device(specs[i].kind))
			continue;
		fd = upatch_dev_prog_open(name, specs[i].kind, i,
					  &scan.prog_ids[i]);
		if (fd < 0)
			ret = fd;
		else
			close(fd);
	}
	if (!ret)
		ret = upatch_each_link_info(name, scan_device_pin, &scan);
	xfree(scan.prog_ids, size_mul(nr_progs, sizeof(*scan.prog_ids)));
	*next = scan.next;
	return ret;
}

struct tcx_prog {
	__u32	index;
	__u32	id;
};

struct tcx_scan {
	struct tcx_members	*members;
	const char		*name;
	struct tcx_prog		*progs;
	__u32			nr_progs;
};

static int scan_tcx_prog(__u32 index, __u32 type, const char *pin, void *ctx)
{
	struct tcx_scan *scan = ctx;
	struct tcx_prog *grown;
	__u32 id;
	int fd;

	if (type != BPF_PROG_TYPE_SCHED_CLS)
		return 0;
	fd = upatch_dev_prog_open(scan->name, UPATCH_ATTACH_TCX_INGRESS, index,
				  &id);
	if (fd < 0)
		return fd;
	close(fd);
	grown = xreallocarray(scan->progs, scan->nr_progs, scan->nr_progs + 1,
			      sizeof(*grown));
	if (!grown)
		return -ENOMEM;
	scan->progs = grown;
	grown[scan->nr_progs++] = (struct tcx_prog){ .index = index, .id = id };
	return 0;
}

static int scan_tcx_link(__u32 index, const char *pin,
			 const struct bpf_link_info *info, void *ctx)
{
	struct tcx_scan *scan = ctx;
	__u32 i;

	if (info->type != BPF_LINK_TYPE_TCX)
		return 0;
	for (i = 0; i < scan->nr_progs; i++) {
		struct tcx_member link = {
			.link_id = info->id, .program = scan->progs[i].index,
			.pin = index, .ifindex = info->tcx.ifindex,
			.type = info->tcx.attach_type, .upatch = scan->name,
		};

		if (scan->progs[i].id == info->prog_id)
			return tcx_members_add(scan->members, &link);
	}
	return 0;
}

static int count_tcx_prog(__u32 index, __u32 type, const char *pin, void *ctx)
{
	__u32 *nr = ctx;

	if (type == BPF_PROG_TYPE_SCHED_CLS)
		(*nr)++;
	return 0;
}

bool upatch_tcx_pinned(const char *name)
{
	__u32 nr = 0;

	return !upatch_each_dev_prog(name, count_tcx_prog, &nr) && nr;
}

/* -ENODATA for pins without a payload, which are of no finished load. */
static int scan_tcx_orders(const struct tcx_scan *scan)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	struct prog_spec *specs;
	struct upatch u = {};
	int ret;

	if (upatch_pin_payload(scan->name, payload))
		return -ENODATA;
	ret = upatch_archive_specs(scan->name, payload, &u, &specs);
	if (ret)
		return ret;
	ret = tcx_members_add_upatch(scan->members, scan->name, &u, specs);
	prog_specs_free(specs, u.hdr.nr_progs);
	upatch_close(&u);
	return ret;
}

struct tcx_members_scan {
	struct tcx_members	*members;
	char			*stale;
};

/* What members hold of one upatch with tcx programs. */
static int scan_tcx_members(struct tcx_scan *scan, char *stale)
{
	int ret = scan_tcx_orders(scan);

	if (ret == -ENODATA)
		return 0;
	if (ret == -ESTALE &&
	    strscpy(stale, scan->name, UPATCH_NAME_MAX + 1) < 0)
		return -ENAMETOOLONG;
	if (ret)
		return ret;
	return upatch_each_link_info(scan->name, scan_tcx_link, scan);
}

static int scan_tcx_upatch(const char *name, void *ctx)
{
	struct tcx_members_scan *all = ctx;
	struct tcx_scan scan = { .members = all->members, .name = name };
	int ret;

	ret = upatch_each_dev_prog(name, scan_tcx_prog, &scan);
	if (!ret && scan.nr_progs)
		ret = scan_tcx_members(&scan, all->stale);
	xfree(scan.progs, size_mul(scan.nr_progs, sizeof(*scan.progs)));
	return ret;
}

int upatch_tcx_members(struct tcx_members *members,
		       char stale[UPATCH_NAME_MAX + 1])
{
	struct tcx_members_scan all = { .members = members, .stale = stale };
	int ret;

	*members = (struct tcx_members){};
	stale[0] = '\0';
	ret = upatch_each_pinned(scan_tcx_upatch, &all);
	if (ret)
		tcx_members_free(members);
	return ret;
}

int upatch_loaded_payload(const char *name,
			  __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	if (!upatch_pin_payload(name, payload))
		return 0;
	return java_agent_payload(name, payload);
}

int upatch_loaded_as(const char *name, __u32 type,
		     const __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	__u8 loaded[UPATCH_PAYLOAD_HASH_LEN];
	int ret;

	ret = type == UPATCH_TYPE_JAVA ? java_agent_payload(name, loaded) :
					 upatch_pin_payload(name, loaded);
	if (ret == -ENOENT || ret == -ENODATA || ret == -ESTALE)
		return 0;
	if (ret)
		return ret;
	return !memcmp(loaded, payload, sizeof(loaded));
}

int upatch_archived_as(const char *name,
		       const __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	struct upatch u;
	int ret;

	ret = upatch_archive_verify(name, payload, &u);
	if (ret == -ESTALE)
		return 0;
	if (ret)
		return ret;
	upatch_close(&u);
	return 1;
}

struct unpinned_walk {
	int	(*cb)(const char *name, void *ctx);
	void	*ctx;
	int	n;
};

static int unpinned_one(const char *name, const char *payload_hex,
			void *ctx)
{
	char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	struct unpinned_walk *w = ctx;
	char dir[PATH_MAX];
	struct stat st;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL) < 0)
		return -ENAMETOOLONG;
	if (!lstat(dir, &st))
		return 0;
	if (errno != ENOENT)
		return -errno;
	if (!upatch_loaded_payload(name, payload)) {
		hex_encode(payload, sizeof(payload), hex);
		if (!strcmp(hex, payload_hex))
			return 0;
	}
	w->n++;
	return w->cb ? w->cb(name, w->ctx) : 0;
}

int upatch_unpinned(const struct measured_set *s,
		    int (*cb)(const char *name, void *ctx), void *ctx)
{
	struct unpinned_walk w = { .cb = cb, .ctx = ctx };
	int ret = measured_each(s, unpinned_one, &w);

	return ret ? ret : w.n;
}

bool upatch_pin_measured(const struct measured_set *s, const char *name,
			 __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	char hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];

	if (upatch_pin_payload(name, payload))
		return false;
	hex_encode(payload, UPATCH_PAYLOAD_HASH_LEN, hex);
	return measured_holds(s, name, hex);
}

/* The log record of the one upatch a walk checks, from its rows. */
struct links_export {
	const struct upatch_link_table	*rows;
	size_t				max_bytes;
	char				*body;
	size_t				body_len;
	/* -ESTALE until the walk reaches the script of the upatch. */
	int				ret;
};

struct checks_walk {
	const struct measured_set	*s;
	struct upatch_checks		*c;
	/* Not the initial network namespace: the devices are another's. */
	bool				devices_foreign;
	const char			*name;
	struct links_export		*export;
};

/* The upatch whose plan is compared, as the records of a boot name it. */
struct planned_upatch {
	const char			*name;
	char				payload_hex[2 * UPATCH_PAYLOAD_HASH_LEN + 1];
	const struct attach_script	*script;
	const struct prog_spec		*specs;
};

static void note_err(int *slot, int err)
{
	if (err < 0 && !*slot)
		*slot = err;
}

static int note_changed(struct checks_walk *w, const char *name)
{
	w->c->nr_changed++;
	return w->c->changed ? w->c->changed(name, w->c->changed_ctx) : 0;
}

/* complete is 1, 0 or -errno, as upatch_links_complete() returns. */
static int note_links(struct checks_walk *w, const char *name, int complete)
{
	if (complete == 1)
		return 0;
	if (complete < 0 && complete != -ESTALE) {
		note_err(&w->c->check_err, complete);
		return 0;
	}
	w->c->nr_lost++;
	return w->c->lost ? w->c->lost(name, w->c->lost_ctx) : 0;
}

/* As upatch_links_complete(), of the archive of a loaded upatch. */
static int archive_links_as_is(const char *name, bool *scripted)
{
	char path[PATH_MAX];
	int ret;

	*scripted = false;
	ret = archive_path(name, path);
	return ret ? ret : links_complete_as_is(name, path, scripted);
}

static bool archive_scripted_as_is(const char *name)
{
	bool scripted;

	archive_links_as_is(name, &scripted);
	return scripted;
}

/* Read from the archive as it is, for a upatch the hash does not vouch for. */
static int note_links_unverified(struct checks_walk *w, const char *name)
{
	bool scripted;

	return note_links(w, name, archive_links_as_is(name, &scripted));
}

static int note_uncovered(struct checks_walk *w, const char *name,
			  const char *dev, const char *why)
{
	w->c->nr_uncovered++;
	if (!w->c->uncovered)
		return 0;
	return w->c->uncovered(name, dev, why, w->c->uncovered_ctx);
}

static int note_skipped(struct checks_walk *w, const char *name,
			const char *dev, const char *why)
{
	w->c->nr_skipped++;
	if (!w->c->skipped)
		return 0;
	return w->c->skipped(name, dev, why, w->c->skipped_ctx);
}

const char *upatch_link_state_name(enum upatch_link_state state)
{
	switch (state) {
	case UPATCH_LINK_ATTACHED:
		return "attached";
	case UPATCH_LINK_PENDING:
		return "pending";
	case UPATCH_LINK_REFUSED:
		return "refused";
	case UPATCH_LINK_SKIPPED:
		return "skipped";
	case UPATCH_LINK_UNPLANNED:
		return "unplanned";
	case UPATCH_LINK_AWAY:
		return "away";
	default:
		return "?";
	}
}

/* From 1, or 0 for a link the chain does not hold or that cannot be read. */
static __u32 tcx_link_position(__u32 ifindex, enum bpf_attach_type type,
			       __u32 link_id)
{
	struct tcx_chain chain;
	__u32 i;

	if (tcx_chain_read(ifindex, type, &chain))
		return 0;
	for (i = 0; i < chain.count; i++)
		if (chain.link_ids[i] == link_id)
			return i + 1;
	return 0;
}

static int note_link(struct checks_walk *w, const struct planned_upatch *planned,
		     __u32 program, const struct upatch_device_link *at)
{
	struct upatch_device_link link = *at;

	if (!w->c->link)
		return 0;
	link.upatch = planned->name;
	link.program = planned->script->programs[program].name;
	link.section = planned->script->programs[program].section;
	return w->c->link(&link, w->c->link_ctx);
}

/* A link the plan names and no pin holds: what status says of it, and its row. */
static int note_unattached(struct checks_walk *w,
			   const struct planned_upatch *planned,
			   const struct attach_link *link, const char *device,
			   enum upatch_link_state state, const char *why)
{
	int ret;

	if (state == UPATCH_LINK_SKIPPED)
		ret = note_skipped(w, planned->name, device, why);
	else
		ret = note_uncovered(w, planned->name, device, why);
	if (ret)
		return ret;
	return note_link(w, planned, link->program, &(struct upatch_device_link){
		.ifindex = link->ifindex, .device = device, .state = state,
		.reason = why,
	});
}

static bool driver_refusal_noted(const struct checks_walk *w,
				 const struct planned_upatch *planned,
				 __u32 program)
{
	return measured_link_refused(w->s, planned->name, planned->payload_hex,
				     planned->script->programs[program].name,
				     "xdp_driver_refused");
}

/* A chain that is full shows why a link is not in it. */
static int note_missing_tcx_link(struct checks_walk *w,
				 const struct planned_upatch *planned,
				 const struct attach_link *link,
				 const struct xdp_device *dev)
{
	__u32 kind = planned->specs[link->program].kind;
	struct tcx_chain chain;
	int err;

	err = tcx_chain_read(link->ifindex, tcx_attach_type(kind), &chain);
	if (err == -ENODEV)
		return 0;
	if (err) {
		note_err(&w->c->coverage_err, err);
		return 0;
	}
	if (!tcx_chain_full(&chain))
		return note_unattached(w, planned, link, dev->name,
				       UPATCH_LINK_PENDING, "not attached");
	return note_unattached(w, planned, link, dev->name,
			       link->skip_refused ? UPATCH_LINK_SKIPPED :
			       UPATCH_LINK_REFUSED, "its chain is full");
}

static int note_missing_link(struct checks_walk *w,
			     const struct planned_upatch *planned,
			     const struct attach_link *link)
{
	struct xdp_device dev;
	__u64 features = 0;
	const char *why;
	__u32 attached;
	bool shown;
	int err;

	err = xdp_device_read(link->ifindex, &dev);
	/* A device gone since the script ran is in no plan the next run makes. */
	if (err == -ENODEV)
		return 0;
	if (err) {
		note_err(&w->c->coverage_err, err);
		return 0;
	}
	if (kind_is_tcx(planned->specs[link->program].kind))
		return note_missing_tcx_link(w, planned, link, &dev);
	attached = xdp_device_attached(&dev);
	if (!attached)
		err = xdp_device_features(link->ifindex, &features);
	why = xdp_uncovered_reason(attached, err, features);
	shown = xdp_refusal_shown(attached, err, features);
	if (!link->skip_refused)
		return note_unattached(w, planned, link, dev.name,
				       shown ? UPATCH_LINK_REFUSED :
				       UPATCH_LINK_PENDING, why);
	if (shown)
		return note_unattached(w, planned, link, dev.name,
				       UPATCH_LINK_SKIPPED, why);
	/*
	 * A device that shows no reason refuses only if its driver said so
	 * to a load or a pass, which the records keep by program. Without
	 * that record, no pass may have reached the device yet.
	 */
	if (driver_refusal_noted(w, planned, link->program))
		return note_unattached(w, planned, link, dev.name,
				       UPATCH_LINK_SKIPPED,
				       "refused by its driver");
	return note_unattached(w, planned, link, dev.name, UPATCH_LINK_PENDING,
			       why);
}

/* A pinned link on a device of this namespace, in the plan or not. */
static int note_pinned_link(struct checks_walk *w,
			    const struct planned_upatch *planned,
			    const struct attach_pinned *pinned, bool planned_here)
{
	__u32 kind = planned->specs[pinned->program].kind;
	struct upatch_device_link link = {
		.ifindex = pinned->ifindex,
		.state = UPATCH_LINK_ATTACHED,
	};
	struct xdp_device dev;
	int ret = 0;

	if ((!planned_here || w->c->link) &&
	    !xdp_device_read(pinned->ifindex, &dev))
		link.device = dev.name;
	if (!planned_here) {
		link.state = UPATCH_LINK_UNPLANNED;
		link.reason = "not in the plan";
		ret = note_uncovered(w, planned->name,
				     link.device ? link.device : "?",
				     link.reason);
	} else if (w->c->link && kind_is_tcx(kind)) {
		link.position = tcx_link_position(pinned->ifindex,
						  tcx_attach_type(kind),
						  pinned->link_id);
	}
	return ret ? ret : note_link(w, planned, pinned->program, &link);
}

static int note_away(struct checks_walk *w, const struct planned_upatch *planned,
		     const struct attach_pinned *pinned)
{
	int ret = 0;

	w->c->nr_away++;
	if (w->c->away)
		ret = w->c->away(planned->name, pinned->away, w->c->away_ctx);
	if (ret)
		return ret;
	return note_link(w, planned, pinned->program, &(struct upatch_device_link){
		.ifindex = pinned->away, .state = UPATCH_LINK_AWAY,
	});
}

static int note_plan_differences(struct checks_walk *w,
				 const struct planned_upatch *planned,
				 const struct attach_plan *plan,
				 struct attach_pins *pins)
{
	int ret = 0;
	__u32 i;

	/* The same links give the same rows in the same order. */
	attach_pins_sort(pins);
	/* A link whose device is gone stays until reconcile removes it. */
	for (i = 0; i < pins->nr_links && !ret; i++) {
		const struct attach_pinned *pinned = &pins->links[i];

		if (pinned->away)
			ret = note_away(w, planned, pinned);
		else if (pinned->ifindex)
			ret = note_pinned_link(w, planned, pinned,
					       attach_plan_find(plan, pinned->program,
								pinned->ifindex));
	}
	for (i = 0; i < plan->nr_links && !ret; i++) {
		const struct attach_link *link = &plan->links[i];

		if (!attach_pins_hold(pins, link->program, link->ifindex))
			ret = note_missing_link(w, planned, link);
	}
	return ret;
}

static int note_probe(struct checks_walk *w, const struct planned_upatch *planned,
		      const struct attach_probe *probe,
		      const struct probe_status *st)
{
	const struct attach_program *program = &planned->script->programs[probe->program];
	char build_id[2 * UPATCH_BUILD_ID_MAX + 1];

	if (!w->c->link)
		return 0;
	hex_encode(probe->build_id, probe->build_id_len, build_id);
	return w->c->link(&(struct upatch_device_link){
		.upatch = planned->name, .program = program->name,
		.section = program->section, .state = st->state,
		.reason = st->reason, .in_file = true, .file = probe->file,
		.build_id = build_id, .offset = probe->offset,
		.cookie = probe->cookie, .no_file = st->file_err != 0,
	}, w->c->link_ctx);
}

static int note_unplanned_probe(struct checks_walk *w,
				const struct planned_upatch *planned,
				const struct probe_pinned *pinned)
{
	struct upatch_device_link link = {
		.upatch = planned->name, .state = UPATCH_LINK_UNPLANNED,
		.reason = "not in the plan", .in_file = true,
		.offset = pinned->offset, .cookie = pinned->cookie,
	};

	if (!w->c->link)
		return 0;
	if (pinned->program != UINT32_MAX) {
		link.program = planned->script->programs[pinned->program].name;
		link.section = planned->script->programs[pinned->program].section;
	}
	return w->c->link(&link, w->c->link_ctx);
}

static int note_probe_count(struct checks_walk *w, const char *name, __u32 nr,
			    const char *one, const char *many)
{
	char why[96];

	if (!nr)
		return 0;
	if (strsprintf(why, sizeof(why), "%u uprobe %s", nr, nr == 1 ? one : many) < 0)
		return note_uncovered(w, name, NULL, many);
	return note_uncovered(w, name, NULL, why);
}

/*
 * The links a plan leaves out of files of their build, as one exception
 * of the upatch: those left out for want of a file are none.
 */
static int note_probe_skips(struct checks_walk *w, const char *name, __u32 nr)
{
	static const char many[] = "uprobe links that files of their build refuse";
	char why[96];

	if (!nr)
		return 0;
	if (nr == 1)
		return note_skipped(w, name, NULL,
				    "1 uprobe link that a file of its build refuses");
	if (strsprintf(why, sizeof(why), "%u %s", nr, many) < 0)
		return note_skipped(w, name, NULL, many);
	return note_skipped(w, name, NULL, why);
}

/*
 * The kernel shows no reason for a probe it does not take. A link that a
 * refusal leaves out is therefore left out once a load or a pass recorded
 * that refusal for its program. Without the record, no pass may have
 * reached the file yet.
 */
static bool kernel_refusal_noted(const struct checks_walk *w,
				 const struct planned_upatch *planned,
				 const struct attach_probe *probe,
				 const struct probe_status *st)
{
	return st->state == UPATCH_LINK_PENDING && st->to_attach &&
	       probe->skip_refused &&
	       measured_link_refused(w->s, planned->name, planned->payload_hex,
				     planned->script->programs[probe->program].name,
				     "uprobe_refused");
}

/*
 * A plan can name a link for each build it knows of each path, so the
 * links into files are counted, where a device has a line of its own.
 */
static int note_probe_differences(struct checks_walk *w,
				  const struct planned_upatch *planned,
				  const struct attach_plan *plan, __u32 nr_progs)
{
	__u32 pending = 0, skipped = 0, unplanned = 0, i;
	struct upatch_probes probes;
	int ret;

	ret = upatch_probes_read(planned->name, planned->specs, nr_progs, plan,
				 &probes);
	for (i = 0; i < probes.nr_status && !ret; i++) {
		struct probe_status st = probes.status[i];

		if (kernel_refusal_noted(w, planned, &plan->probes[i], &st)) {
			st.state = UPATCH_LINK_SKIPPED;
			st.reason = "refused by the kernel";
		}
		if (st.state == UPATCH_LINK_PENDING || st.state == UPATCH_LINK_REFUSED)
			pending++;
		else if (st.state == UPATCH_LINK_SKIPPED && !st.file_err)
			skipped++;
		ret = note_probe(w, planned, &plan->probes[i], &st);
	}
	for (i = 0; i < probes.pins.nr && !ret; i++) {
		if (probes.planned[i])
			continue;
		unplanned++;
		ret = note_unplanned_probe(w, planned, &probes.pins.links[i]);
	}
	upatch_probes_free(&probes);
	if (!ret)
		ret = note_probe_count(w, planned->name, pending,
				       "link of its plan is not attached",
				       "links of its plan are not attached");
	if (!ret)
		ret = note_probe_count(w, planned->name, unplanned,
				       "link is not in its plan",
				       "links are not in its plan");
	if (!ret)
		ret = note_probe_skips(w, planned->name, skipped);
	return ret;
}

static int note_map_difference(struct checks_walk *w, const char *name,
			       const struct plan_map *map,
			       const struct attach_map *want)
{
	struct map_plan_gap gap;
	char why[96];
	int ret;

	ret = map_plan_compare(map, want, &gap);
	if (!ret && !gap.missing && !gap.stale)
		return 0;
	if (ret && ret != -EINVAL) {
		note_err(&w->c->coverage_err, ret);
		return 0;
	}
	if (ret)
		ret = strsprintf(why, sizeof(why), "the map %s does not take the entries of its plan",
				 want->name);
	else if (gap.missing)
		ret = strsprintf(why, sizeof(why), "the map %s lacks %u of the %u entries of its plan",
				 want->name, gap.missing, want->nr_entries);
	else
		ret = strsprintf(why, sizeof(why), "the map %s holds %u %s that its plan does not name",
				 want->name, gap.stale, gap.stale == 1 ? "entry" : "entries");
	return note_uncovered(w, name, NULL, ret < 0 ?
			      "a map differs from the entries of its plan" : why);
}

static int note_map_differences(struct checks_walk *w, const char *name,
				const struct attach_plan *plan)
{
	struct plan_map *maps = NULL;
	int ret = 0;
	__u32 i;

	if (!plan->nr_maps)
		return 0;
	ret = plan_maps_open(name, plan, &maps);
	if (ret == -ENOENT)
		return note_uncovered(w, name, NULL,
				      "its plan names a map it has not pinned");
	if (ret) {
		note_err(&w->c->coverage_err, ret);
		return 0;
	}
	for (i = 0; i < plan->nr_maps && !ret; i++)
		ret = note_map_difference(w, name, &maps[i], &plan->maps[i]);
	plan_maps_close(maps, plan->nr_maps);
	return ret;
}

int upatch_labels_lacking(const struct attach_plan *plan, __u32 *lacking)
{
	struct policy_labeled labeled;
	__u32 i, next;
	int ret;

	*lacking = 0;
	for (i = 0; i < plan->nr_labels; i = next) {
		const char *path = plan->labels[i].path;
		__u64 bits = attach_label_bits(plan, i, &next);

		ret = policy_label_read(-1, path, policy_path_pattern(path),
					bits, &labeled);
		if (ret == -ENOENT || ret == -ENOTDIR)
			continue;
		if (ret)
			return ret;
		*lacking += labeled.lacking;
	}
	return 0;
}

static int export_rows(struct links_export *export,
		       const struct attach_script *script,
		       const struct upatch *u)
{
	const struct upatch_link_table *rows = export->rows;
	struct attach_export_link *links = NULL;
	__u32 i;
	int ret;

	if (rows->nr) {
		links = xcalloc(rows->nr, sizeof(*links));
		if (!links)
			return -ENOMEM;
	}
	for (i = 0; i < rows->nr; i++)
		links[i] = (struct attach_export_link){
			.program = rows->rows[i].program,
			.ifindex = rows->rows[i].ifindex,
			.in_file = rows->rows[i].in_file,
			.file = rows->rows[i].file,
			.build_id = rows->rows[i].build_id,
			.offset = rows->rows[i].offset,
			.cookie = rows->rows[i].cookie,
			.state = upatch_link_state_name(rows->rows[i].state),
			.reason = rows->rows[i].reason,
		};
	ret = attach_script_export(script, u, links, rows->nr,
				   export->max_bytes, &export->body,
				   &export->body_len);
	xfree(links, (size_t)rows->nr * sizeof(*links));
	return ret;
}

/*
 * Under the lock, as the pins are: a load that attaches between the
 * script's read of the devices and the read of the pins would otherwise
 * show its device as not attached.
 */
static int check_coverage(struct checks_walk *w, const char *name,
			  const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			  const struct upatch *u,
			  const struct prog_spec *specs,
			  struct attach_plan *plan)
{
	struct planned_upatch planned = { .name = name, .specs = specs };
	struct attach_upatch_script script;
	struct attach_pins pins = {};
	__u32 next;
	int ret;

	if (!w->c->uncovered && !w->c->link && !w->c->uncovered_binary)
		return 0;
	/* Whether a script exports at all is known in any namespace. */
	if (w->devices_foreign && !w->export)
		return 0;
	ret = attach_script_open(u, specs, u->hdr.nr_progs, &script);
	if (ret == -ENOENT && w->export) {
		w->export->ret = -ENODATA;
		return 0;
	}
	if (ret) {
		note_err(&w->c->coverage_err, ret);
		return 0;
	}
	if (w->export && !script.script.export) {
		w->export->ret = -ENODATA;
		attach_script_close(&script);
		return 0;
	}
	if (w->devices_foreign) {
		attach_script_close(&script);
		return 0;
	}
	ret = attach_script_plan(&script.script, u, ATTACH_REASON_EVENT, plan);
	if (ret == -EINVAL) {
		attach_script_close(&script);
		w->c->nr_failed_scripts++;
		return note_uncovered(w, name, NULL, "the attach script failed");
	}
	if (!ret)
		ret = upatch_device_pins(name, specs, u->hdr.nr_progs, &pins,
					 &next);
	if (!ret) {
		hex_encode(payload, UPATCH_PAYLOAD_HASH_LEN, planned.payload_hex);
		planned.script = &script.script;
		w->c->nr_plans++;
		ret = note_plan_differences(w, &planned, plan, &pins);
	}
	if (!ret)
		ret = note_probe_differences(w, &planned, plan, u->hdr.nr_progs);
	if (!ret)
		ret = note_map_differences(w, name, plan);
	if (!ret && w->export)
		w->export->ret = export_rows(w->export, &script.script, u);
	attach_pins_free(&pins);
	attach_script_close(&script);
	if (ret < 0) {
		note_err(&w->c->coverage_err, ret);
		return 0;
	}
	return ret;
}

static int note_uncovered_binary(const char *path, const char *why, void *ctx)
{
	struct checks_walk *w = ctx;

	w->c->nr_uncovered_binaries++;
	return w->c->uncovered_binary(w->name, path, why,
				      w->c->uncovered_binary_ctx);
}

/* The files u probes and labels, against what its load recorded. */
static int check_binaries(struct checks_walk *w, const char *name,
			  const struct upatch *u, const struct prog_spec *specs,
			  const struct attach_plan *plan)
{
	struct upatch_files files = {
		.specs = specs,
		.nr_progs = u->hdr.nr_progs,
		.plan = plan,
	};
	struct upatch_probed *probed;
	int ret;

	if (!w->c->uncovered_binary)
		return 0;
	probed = xcalloc(files.nr_progs, sizeof(*probed));
	if (!probed) {
		note_err(&w->c->binary_coverage_err, -ENOMEM);
		return 0;
	}
	w->name = name;
	ret = upatch_pin_probed(name, probed, files.nr_progs);
	if (ret >= 0) {
		files.probed = probed;
		files.nr_probed = (size_t)ret;
		ret = upatch_files_each_uncovered(&files, note_uncovered_binary,
						  w);
	}
	xfree(probed, size_mul(files.nr_progs, sizeof(*probed)));
	note_err(&w->c->binary_coverage_err, ret);
	return max(ret, 0);
}

/*
 * One verified read of a upatch's archive serves the checks: its hash,
 * the links its metadata implies, the files it labels or probes, and
 * the device links and map entries its attach script plans where it has
 * device programs or a script.
 */
static int check_one(const char *name, void *ctx)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	struct checks_walk *w = ctx;
	struct prog_spec *specs = NULL;
	struct attach_plan plan = {};
	struct upatch_pins pins;
	struct upatch u;
	bool with_plan;
	int ret;

	if (w->c->only && strcmp(name, w->c->only))
		return 0;
	if (!upatch_pin_measured(w->s, name, payload))
		return 0;
	ret = upatch_pins_read(name, &pins);
	if (ret && ret != -ENOENT) {
		note_err(&w->c->check_err, ret);
		note_err(&w->c->coverage_err, ret);
		note_err(&w->c->binary_coverage_err, ret);
	}
	if (ret)
		return note_links_unverified(w, name);
	/* A script exports of a upatch without a device program as well. */
	with_plan = pins.nr_dev_progs || w->export;
	ret = upatch_archive_verify(name, payload, &u);
	/* Whether an archive that does not verify has a script is read from it as it is. */
	if (ret && !with_plan)
		with_plan = archive_scripted_as_is(name);
	if (ret == -ESTALE && with_plan) {
		ret = note_changed(w, name);
		return ret ? ret : note_links_unverified(w, name);
	}
	if (ret) {
		if (with_plan) {
			note_err(&w->c->check_err, ret);
			note_err(&w->c->coverage_err, ret);
		}
		note_err(&w->c->binary_coverage_err, ret);
		return note_links_unverified(w, name);
	}
	with_plan = with_plan || upatch_has_attach_script(&u);
	/* The bytes are what was loaded; metadata it cannot parse is a lost link. */
	ret = upatch_verified_specs(&u, &specs);
	if (ret) {
		upatch_close(&u);
		if (ret != -ESTALE) {
			note_err(&w->c->check_err, ret);
			if (with_plan)
				note_err(&w->c->coverage_err, ret);
			note_err(&w->c->binary_coverage_err, ret);
			return 0;
		}
		return note_links(w, name, ret);
	}
	ret = note_links(w, name, links_complete_specs(name, specs,
						       u.hdr.nr_progs));
	if (!ret && with_plan)
		ret = check_coverage(w, name, payload, &u, specs, &plan);
	if (!ret)
		ret = check_binaries(w, name, &u, specs, &plan);
	attach_plan_free(&plan);
	prog_specs_free(specs, u.hdr.nr_progs);
	upatch_close(&u);
	return ret;
}

static int note_out_of_order(const struct tcx_member *link, void *ctx)
{
	static const char why[] = "out of order in its chain";
	struct checks_walk *w = ctx;
	struct xdp_device dev;

	if (xdp_device_read(link->ifindex, &dev))
		return note_uncovered(w, link->upatch, "?", why);
	return note_uncovered(w, link->upatch, dev.name, why);
}

/*
 * The order of a chain is of all its upatches at once, so their archives
 * are read once more, after the walk that checked each. One that changed
 * is the hash check's to report.
 */
static void check_tcx_order(struct checks_walk *w)
{
	char stale[UPATCH_NAME_MAX + 1];
	struct tcx_members members;
	int ret;

	if (!w->c->uncovered || w->c->only || w->devices_foreign)
		return;
	ret = upatch_tcx_members(&members, stale);
	if (!ret)
		ret = tcx_members_misplaced(&members, note_out_of_order, w);
	tcx_members_free(&members);
	if (ret != -ESTALE)
		note_err(&w->c->coverage_err, ret);
}

static void link_row_free(struct upatch_device_link *row)
{
	xstrfree((char *)row->upatch);
	xstrfree((char *)row->program);
	xstrfree((char *)row->section);
	xstrfree((char *)row->device);
	xstrfree((char *)row->reason);
	xstrfree((char *)row->file);
	xstrfree((char *)row->build_id);
}

static bool copied(const char **to, const char *from)
{
	*to = from ? xstrdup(from) : NULL;
	return !from || *to;
}

int upatch_link_table_add(const struct upatch_device_link *link, void *ctx)
{
	struct upatch_link_table *table = ctx;
	struct upatch_device_link *row;

	if (table->nr == table->room) {
		struct upatch_device_link *grown;
		__u32 room = 16;

		if (table->room && check_mul_overflow(table->room, 2, &room))
			return -EOVERFLOW;
		grown = xreallocarray(table->rows, table->room, room,
				      sizeof(*grown));
		if (!grown)
			return -ENOMEM;
		table->rows = grown;
		table->room = room;
	}
	row = &table->rows[table->nr];
	*row = *link;
	if (!copied(&row->upatch, link->upatch) ||
	    !copied(&row->program, link->program) ||
	    !copied(&row->section, link->section) ||
	    !copied(&row->device, link->device) ||
	    !copied(&row->reason, link->reason) ||
	    !copied(&row->file, link->file) ||
	    !copied(&row->build_id, link->build_id)) {
		link_row_free(row);
		return -ENOMEM;
	}
	table->nr++;
	return 0;
}

void upatch_link_table_free(struct upatch_link_table *table)
{
	__u32 i;

	for (i = 0; i < table->nr; i++)
		link_row_free(&table->rows[i]);
	xfree(table->rows, size_mul(table->room, sizeof(*table->rows)));
	*table = (struct upatch_link_table){};
}

static int plan_of_archive(const char *name,
			   const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			   struct attach_recorder *recorder,
			   struct upatch_planned *planned)
{
	const struct attach_script *script = &planned->script.script;
	int ret;

	ret = netns_initial();
	if (ret)
		return ret;
	ret = upatch_archive_specs(name, payload, &planned->u, &planned->specs);
	if (ret)
		return ret;
	ret = attach_script_open(&planned->u, planned->specs,
				 planned->u.hdr.nr_progs, &planned->script);
	if (ret)
		return ret == -ENOENT ? -ENODATA : ret;
	hex_encode(payload, UPATCH_PAYLOAD_HASH_LEN, planned->payload_hex);
	planned->ran = true;
	if (recorder)
		return attach_script_record(script, &planned->u,
					    ATTACH_REASON_EVENT, recorder,
					    &planned->plan);
	return attach_script_plan(script, &planned->u, ATTACH_REASON_EVENT,
				  &planned->plan);
}

int upatch_plan_read(const char *name, struct attach_recorder *recorder,
		     struct upatch_planned *planned)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	struct measured_set *mset = NULL;
	int lock, ret;

	*planned = (struct upatch_planned){};
	lock = eventlog_lock();
	if (lock < 0)
		return lock;
	ret = measured_set_boot(&mset);
	if (!ret && !upatch_pin_measured(mset, name, payload))
		ret = -ENOENT;
	if (!ret)
		ret = plan_of_archive(name, payload, recorder, planned);
	measured_set_free(mset);
	eventlog_unlock(lock);
	return ret;
}

void upatch_planned_free(struct upatch_planned *planned)
{
	attach_plan_free(&planned->plan);
	attach_script_close(&planned->script);
	prog_specs_free(planned->specs, planned->u.hdr.nr_progs);
	upatch_close(&planned->u);
	*planned = (struct upatch_planned){};
}

__u32 upatch_link_table_count(const struct upatch_link_table *table, bool in_file)
{
	__u32 i, nr = 0;

	for (i = 0; i < table->nr; i++) {
		if (table->rows[i].in_file == in_file)
			nr++;
	}
	return nr;
}

static void emit_text_or_null(struct json_emit *e, const char *key, const char *text)
{
	if (text)
		json_kv_string_lossy(e, key, text);
	else
		json_kv_null(e, key);
}

static void emit_file_link(struct json_emit *e, const struct upatch_device_link *link)
{
	emit_text_or_null(e, "program", link->program);
	emit_text_or_null(e, "section", link->section);
	emit_text_or_null(e, "file", link->file);
	emit_text_or_null(e, "build_id", link->build_id);
	json_kv_u64(e, "offset", link->offset);
	json_kv_u64(e, "cookie", link->cookie);
}

static void emit_device_link(struct json_emit *e, const struct upatch_device_link *link)
{
	json_kv_string(e, "program", link->program);
	json_kv_string_lossy(e, "section", link->section);
	json_kv_u64(e, "ifindex", link->ifindex);
	emit_text_or_null(e, "device", link->device);
}

void upatch_link_emit_json(struct json_emit *e,
			   const struct upatch_device_link *link,
			   bool with_upatch)
{
	json_obj_open(e);
	if (with_upatch)
		json_kv_string(e, "upatch", link->upatch);
	if (link->in_file)
		emit_file_link(e, link);
	else
		emit_device_link(e, link);
	json_kv_string(e, "state", upatch_link_state_name(link->state));
	if (!link->in_file && link->position)
		json_kv_u64(e, "position", link->position);
	else if (!link->in_file)
		json_kv_null(e, "position");
	if (link->reason)
		json_kv_string(e, "reason", link->reason);
	else
		json_kv_null(e, "reason");
	json_obj_close(e);
}

static bool link_is_pinned(enum upatch_link_state state)
{
	return state == UPATCH_LINK_ATTACHED ||
	       state == UPATCH_LINK_UNPLANNED || state == UPATCH_LINK_AWAY;
}

static void count_link(const struct upatch_device_link *link, __u64 *attached,
		       __u64 *missing)
{
	if (link_is_pinned(link->state))
		(*attached)++;
	else
		(*missing)++;
}

/*
 * A plan names a link for each build it knows of a path, and a node has
 * one of them there: the links left out for the others say nothing of
 * the node, and would be most of its table. One left out of a file of
 * its build is a program the node runs without.
 */
static bool link_in_node_table(const struct upatch_device_link *link)
{
	return link->in_file &&
	       !(link->state == UPATCH_LINK_SKIPPED && link->no_file);
}

/*
 * The key is there only with a row, so that the table of a node without
 * a link into a file keeps the bytes, and the hash, it has always had.
 */
static void emit_node_file_links(struct json_emit *e,
				 const struct upatch_link_table *table,
				 __u64 *attached, __u64 *missing)
{
	bool open = false;
	__u32 i;

	for (i = 0; i < table->nr; i++) {
		if (!link_in_node_table(&table->rows[i]))
			continue;
		if (!open)
			json_arr_open(e, "uprobe_links");
		open = true;
		upatch_link_emit_json(e, &table->rows[i], true);
		count_link(&table->rows[i], attached, missing);
	}
	if (open)
		json_arr_close(e);
}

void upatch_link_table_emit(struct json_emit *e,
			    const struct upatch_link_table *table,
			    __u64 *attached, __u64 *missing)
{
	__u32 i;

	*attached = 0;
	*missing = 0;
	json_obj_open(e);
	json_kv_string(e, "schema", "shirudo.attach/1");
	json_arr_open(e, "links");
	for (i = 0; i < table->nr; i++) {
		if (table->rows[i].in_file)
			continue;
		upatch_link_emit_json(e, &table->rows[i], true);
		count_link(&table->rows[i], attached, missing);
	}
	json_arr_close(e);
	emit_node_file_links(e, table, attached, missing);
	json_obj_close(e);
}

static int note_unrestored(const char *name, const char *path,
			   const char *why, void *ctx)
{
	struct upatch_checks *c = ctx;

	c->nr_uncovered_binaries++;
	return c->uncovered_binary(name, path, why, c->uncovered_binary_ctx);
}

static void walk_run(struct checks_walk *w)
{
	struct upatch_checks *c = w->c;
	int ret;

	/*
	 * Elsewhere the devices are another namespace's, whether or not a
	 * upatch with a device program is found to check them against.
	 */
	if (c->uncovered || c->link) {
		ret = netns_initial();
		note_err(&c->coverage_err, ret);
		w->devices_foreign = ret != 0;
	}
	ret = upatch_each_pinned(check_one, w);
	/* Nothing walked is nothing checked, coverage included. */
	if (ret < 0) {
		note_err(&c->check_err, ret);
		note_err(&c->coverage_err, ret);
		note_err(&c->binary_coverage_err, ret);
	}
	if (!ret)
		check_tcx_order(w);
	if (!ret && c->uncovered_binary)
		note_err(&c->binary_coverage_err,
			 upatch_each_unrestored(note_unrestored, c));
}

void upatch_checks_run(const struct measured_set *s, struct upatch_checks *c)
{
	struct checks_walk w = { .s = s, .c = c };

	walk_run(&w);
}

/* The rows of name under the register lock and, with export, its record. */
static int device_links_read(const char *name, struct upatch_link_table *table,
			     struct links_export *export)
{
	struct upatch_checks checks = {
		.link = upatch_link_table_add,
		.link_ctx = table,
		.only = name,
	};
	struct checks_walk w = { .c = &checks, .export = export };
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	struct measured_set *mset = NULL;
	struct upatch_pins pins;
	int lock, ret;

	*table = (struct upatch_link_table){};
	lock = eventlog_lock();
	if (lock < 0)
		return lock;
	ret = measured_set_boot(&mset);
	if (!ret && !upatch_pin_measured(mset, name, payload))
		ret = -ENOENT;
	if (!ret)
		ret = upatch_pins_read(name, &pins);
	if (!ret && (pins.nr_dev_progs || export)) {
		w.s = mset;
		walk_run(&w);
		ret = checks.coverage_err;
		if (!ret && checks.nr_failed_scripts)
			ret = -EINVAL;
		if (export && export->ret == -ENODATA)
			ret = -ENODATA;
		else if (!ret && export)
			ret = export->ret;
		else if (!ret && !checks.nr_plans)
			ret = -ESTALE;
	}
	measured_set_free(mset);
	eventlog_unlock(lock);
	return ret;
}

int upatch_device_links(const char *name, struct upatch_link_table *table)
{
	return device_links_read(name, table, NULL);
}

int upatch_links_export(const char *name, size_t max_bytes, char **out,
			size_t *out_len)
{
	struct upatch_link_table table;
	struct links_export export = {
		.rows = &table,
		.max_bytes = max_bytes,
		.ret = -ESTALE,
	};
	int ret;

	ret = device_links_read(name, &table, &export);
	upatch_link_table_free(&table);
	if (ret) {
		xfree(export.body, export.body_len + 1);
		return ret;
	}
	*out = export.body;
	*out_len = export.body_len;
	return 0;
}

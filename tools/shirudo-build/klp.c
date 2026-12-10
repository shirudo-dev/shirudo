// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The KLPM section of a klp upatch: each livepatch module klp-build
 * wrote, signed for the kernel's module loader with the klp key, beside
 * the build ID of the kernel it is built for.
 */

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/byteorder.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "util/elf_target.h"
#include "util/hex.h"
#include "util/io.h"
#include "util/kernel_build_id.h"
#include "util/log.h"
#include "util/malloc.h"
#include "util/sign.h"
#include "util/upatch.h"

#include "klp.h"

#define KLP_SIG_MAX	16384u

struct klp_build {
	__u8	*module;		/* signed */
	size_t	module_len;
	__u8	build_id[UPATCH_BUILD_ID_MAX];
	__u32	build_id_len;
	char	release[UPATCH_KLP_RELEASE_MAX];
};

/* A copy of /sys/kernel/notes, for a kernel whose vmlinux is not at hand. */
static int notes_build_id(const char *path, struct klp_build *b)
{
	char hex[KERNEL_BUILD_ID_STRING_MAX];
	size_t len, id_len;
	__u8 *notes;
	int ret;

	ret = read_file(path, 64 * 1024, &notes, &len);
	if (ret)
		return ret;
	ret = kernel_build_id_from_notes(notes, len, hex);
	xfree(notes, len + 1);
	if (ret)
		return ret;
	ret = hex_decode_max(hex, b->build_id, sizeof(b->build_id), &id_len);
	b->build_id_len = (__u32)id_len;
	return ret;
}

static int kernel_build_id(const char *path, struct klp_build *b)
{
	int fd, ret;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		ret = -errno;
		pr_err("%s: %s", path, strerror(-ret));
		return ret;
	}
	ret = elf_build_id_fd(fd, b->build_id, &b->build_id_len);
	close(fd);
	if (ret == -EINVAL)
		ret = notes_build_id(path, b);
	if (ret)
		pr_err("%s: no GNU build ID of a kernel: neither a vmlinux nor a copy of /sys/kernel/notes",
		       path);
	return ret;
}

/*
 * What the target and its kernel require of a module, refused here where
 * the operator sees it.
 */
static int check_module(const char *path, const struct kmod *m,
			char release[UPATCH_KLP_RELEASE_MAX])
{
	if (m->sig) {
		pr_err("%s is signed already; shirudo build signs it with --klp-key",
		       path);
		return -EINVAL;
	}
	if (!m->livepatch) {
		pr_err("%s is no livepatch module: its .modinfo has no livepatch tag",
		       path);
		return -EINVAL;
	}
	if (!m->name || !kmod_name_valid(m->name, m->name_len)) {
		pr_err("%s: the module name must be 1 to %u of [A-Za-z0-9_-]",
		       path, KMOD_NAME_MAX);
		return -EINVAL;
	}
	if (!kmod_names_agree(m)) {
		pr_err("%s: the name in .modinfo is not the one in .gnu.linkonce.this_module",
		       path);
		return -EINVAL;
	}
	if (kmod_release(m, release, UPATCH_KLP_RELEASE_MAX)) {
		pr_err("%s: no kernel release in its vermagic", path);
		return -EINVAL;
	}
	return 0;
}

/*
 * The module as the kernel's module signing appends a signature to it:
 * the object, the DER PKCS#7, struct module_signature and the marker.
 */
static int sign_module(const __u8 *obj, size_t obj_len, const char *key,
		       const char *cert, struct klp_build *b)
{
	struct sign_io sio = {
		.insns		= obj,
		.insns_sz	= obj_len,
		.signature_sz	= KLP_SIG_MAX,
	};
	__u8 info[KMOD_SIG_INFO_LEN] = { [2] = KMOD_SIG_PKCS7 };
	size_t len;
	__u8 *sig;
	int ret;

	sig = xmalloc(KLP_SIG_MAX);
	if (!sig)
		return -ENOMEM;
	sio.signature = sig;
	ret = cms_sign(&sio, key, cert);
	if (ret) {
		pr_err("cannot sign the module: %d", ret);
		goto out;
	}
	put_be32(info + 8, (__u32)sio.signature_sz);
	len = obj_len + sio.signature_sz + sizeof(info) + KMOD_SIG_MAGIC_LEN;
	b->module = xmalloc(len);
	if (!b->module) {
		ret = -ENOMEM;
		goto out;
	}
	memcpy(b->module, obj, obj_len);
	memcpy(b->module + obj_len, sig, sio.signature_sz);
	memcpy(b->module + obj_len + sio.signature_sz, info, sizeof(info));
	memcpy(b->module + len - KMOD_SIG_MAGIC_LEN, KMOD_SIG_MAGIC,
	       KMOD_SIG_MAGIC_LEN);
	b->module_len = len;
out:
	xfree(sig, KLP_SIG_MAX);
	return ret;
}

static int build_one(const struct klp_input *in, const char *key,
		     const char *cert, struct klp_build *b,
		     char name[KMOD_NAME_MAX + 1])
{
	struct kmod m;
	size_t len;
	__u8 *obj;
	int ret;

	ret = read_file(in->module, UPATCH_FILE_MAX, &obj, &len);
	if (ret) {
		pr_err("read %s: %s", in->module, strerror(-ret));
		return ret;
	}
	ret = kmod_parse(obj, len, &m);
	if (ret)
		pr_err("%s is no kernel module", in->module);
	if (!ret)
		ret = check_module(in->module, &m, b->release);
	if (!ret && name[0] && !span_equals_str(m.name, m.name_len, name)) {
		pr_err("%s: every module of a klp upatch takes one name, %s",
		       in->module, name);
		ret = -EINVAL;
	}
	if (!ret && !name[0]) {
		memcpy(name, m.name, m.name_len);
		name[m.name_len] = '\0';
	}
	if (!ret)
		ret = kernel_build_id(in->kernel, b);
	if (!ret)
		ret = sign_module(obj, len, key, cert, b);
	xfree(obj, len + 1);
	return ret;
}

static bool build_id_taken(const struct klp_build *b, __u32 n)
{
	for (__u32 i = 0; i < n; i++)
		if (b[i].build_id_len == b[n].build_id_len &&
		    !memcmp(b[i].build_id, b[n].build_id, b[n].build_id_len))
			return true;
	return false;
}

static size_t align8(size_t v)
{
	return (v + 7) & ~(size_t)7;
}

static int section_layout(const struct klp_build *b, __u32 n, __u8 **out,
			  __u32 *out_len)
{
	struct upatch_klp_header h = {
		.magic		= cpu_to_le32(UPATCH_KLP_MAGIC),
		.version	= cpu_to_le32(UPATCH_KLP_VERSION),
		.flags		= cpu_to_le32(UPATCH_KLP_REPLACE),
		.nr_builds	= cpu_to_le32(n),
	};
	size_t len = sizeof(h) + n * sizeof(struct upatch_klp_build), off;
	__u8 *p;

	for (__u32 i = 0; i < n; i++)
		len = align8(len) + b[i].module_len;
	if (len > UPATCH_FILE_MAX) {
		pr_err("the modules do not fit a upatch of %u bytes",
		       UPATCH_FILE_MAX);
		return -E2BIG;
	}
	p = xcalloc(1, len);
	if (!p)
		return -ENOMEM;
	memcpy(p, &h, sizeof(h));
	off = sizeof(h) + n * sizeof(struct upatch_klp_build);
	for (__u32 i = 0; i < n; i++) {
		struct upatch_klp_build e = {
			.build_id_len	= cpu_to_le32(b[i].build_id_len),
			.module_len	= cpu_to_le32((__u32)b[i].module_len),
		};

		off = align8(off);
		e.module_off = cpu_to_le32((__u32)off);
		memcpy(e.build_id, b[i].build_id, b[i].build_id_len);
		memcpy(e.release, b[i].release, sizeof(e.release));
		memcpy(p + sizeof(h) + i * sizeof(e), &e, sizeof(e));
		memcpy(p + off, b[i].module, b[i].module_len);
		off += b[i].module_len;
	}
	*out = p;
	*out_len = (__u32)len;
	return 0;
}

int klp_section_build(const struct klp_input *in, __u32 n,
		      const char *klp_key, const char *klp_cert,
		      __u8 **section, __u32 *len,
		      char module_name[KMOD_NAME_MAX + 1])
{
	struct klp_build *b;
	__u32 i;
	int ret = 0;

	*section = NULL;
	*len = 0;
	module_name[0] = '\0';
	if (!n || n > UPATCH_KLP_BUILDS_MAX) {
		pr_err("a klp upatch takes 1 to %u modules",
		       UPATCH_KLP_BUILDS_MAX);
		return -EINVAL;
	}
	b = xcalloc(n, sizeof(*b));
	if (!b)
		return -ENOMEM;
	for (i = 0; i < n && !ret; i++) {
		ret = build_one(&in[i], klp_key, klp_cert, &b[i], module_name);
		if (!ret && build_id_taken(b, i)) {
			pr_err("%s: a second module for the kernel of %s",
			       in[i].module, in[i].kernel);
			ret = -EEXIST;
		}
	}
	if (!ret)
		ret = section_layout(b, n, section, len);
	for (i = 0; i < n; i++)
		xfree(b[i].module, b[i].module_len);
	xfree(b, n * sizeof(*b));
	return ret;
}

// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The SLIB section and the rodata of a upatch that ships a library: one
 * whose uprobe replaces a function with the library's, and one whose
 * uprobe on the dynamic linker loads the library in place of another.
 */

#include <errno.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>

#include <bpf/btf.h>
#include <bpf/libbpf.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>
#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "elf_target.h"
#include "io.h"
#include "log.h"
#include "malloc.h"
#include "paths.h"
#include "replace.h"
#include "upatch.h"
#include "uprobe-source.h"

/*
 * The sizes of the rodata the uprobe reads; upatches/func-replace and
 * upatches/lib-replace declare the variables with the same names and
 * sizes.
 */
#define REPLACE_PATH_MAX	128u
#define REPLACE_NAME_MAX	64u

/* Of the replacement library and of libc, not their files. */
struct replace_addrs {
	__u64	func;
	__u64	dlopen;
};

static int resolve_func(const char *path, const char *name, __u64 *vaddr)
{
	int ret = elf_func_vaddr(path, name, vaddr);

	if (ret)
		pr_err("cannot find function %s in %s: %s", name, path,
		       strerror(-ret));
	return ret;
}

static int resolve_addrs(const struct replace_func *spec, const char *libc,
			 struct replace_addrs *addrs)
{
	int ret;

	ret = resolve_func(spec->lib_path, spec->func, &addrs->func);
	if (!ret)
		ret = resolve_func(libc, "dlopen", &addrs->dlopen);
	return ret;
}

static struct bpf_map *rodata_map(struct bpf_object *obj)
{
	struct bpf_map *m;

	bpf_object__for_each_map(m, obj) {
		const char *name = bpf_map__name(m);
		size_t n = strlen(name);

		if (n >= 7 && !strcmp(name + n - 7, ".rodata"))
			return m;
	}
	return NULL;
}

/* The len bytes of the rodata variable var set to val. */
static int rodata_set(struct bpf_object *obj, const char *var,
		      const void *val, size_t len)
{
	const struct btf_var_secinfo *vsi;
	const struct btf_type *sec;
	struct bpf_map *map;
	struct btf *btf;
	size_t size = 0;
	__u32 i, vlen;
	__s32 sec_id;
	__u8 *data;

	btf = bpf_object__btf(obj);
	map = rodata_map(obj);
	if (!btf || !map)
		return -ENOENT;
	sec_id = btf__find_by_name_kind(btf, ".rodata", BTF_KIND_DATASEC);
	if (sec_id < 0)
		return -ENOENT;
	data = bpf_map__initial_value(map, &size);
	if (!data)
		return -ENOENT;
	sec = btf__type_by_id(btf, (__u32)sec_id);
	if (!sec)
		return -ENOENT;
	vsi = btf_var_secinfos(sec);
	vlen = btf_vlen(sec);
	for (i = 0; i < vlen; i++, vsi++) {
		const struct btf_type *t = btf__type_by_id(btf, vsi->type);
		const char *name = t ? btf__name_by_offset(btf, t->name_off) : NULL;

		if (!name || strcmp(name, var))
			continue;
		if (vsi->size != len || vsi->offset > size ||
		    len > size - vsi->offset)
			return -EINVAL;
		memcpy(data + vsi->offset, val, len);
		return 0;
	}
	return -ENOENT;
}

static int rodata_set_str(struct bpf_object *obj, const char *var,
			  const char *s, size_t cap)
{
	char buf[REPLACE_PATH_MAX] = {};

	if (cap > sizeof(buf) || strscpy(buf, s, cap) < 0)
		return -ENAMETOOLONG;
	return rodata_set(obj, var, buf, cap);
}

static const char *file_name(const char *path)
{
	const char *slash = strrchr(path, '/');

	return slash ? slash + 1 : path;
}

/* Where the target installs the library of upatch, as the program holds it. */
static int installed_path(const char *upatch, char path[REPLACE_PATH_MAX])
{
	if (!upatch_so_path(path, REPLACE_PATH_MAX, upatch))
		return 0;
	pr_err("the library of %s does not fit the %u bytes the program holds its path in",
	       upatch, REPLACE_PATH_MAX);
	return -ENAMETOOLONG;
}

static int bake_rodata(struct bpf_object *obj, const char *name, const struct replace_func *spec,
		       const struct replace_addrs *addrs)
{
	__u64 func = addrs->func, dlopen = addrs->dlopen;
	char so_path[REPLACE_PATH_MAX];
	int ret;

	ret = installed_path(name, so_path);
	if (ret)
		return ret;
	ret = rodata_set_str(obj, "replace_so_path", so_path, REPLACE_PATH_MAX);
	if (!ret)
		ret = rodata_set_str(obj, "replace_libc_name", file_name(spec->libc_path),
				     REPLACE_NAME_MAX);
	if (!ret)
		ret = rodata_set(obj, "replace_sym_off", &func, sizeof(func));
	if (!ret)
		ret = rodata_set(obj, "replace_dlopen_off", &dlopen, sizeof(dlopen));
	if (ret)
		pr_err("cannot set the replacement rodata of %s: %s", name, strerror(-ret));
	return ret;
}

static int libc_build_id(const char *path, __u8 id[UPATCH_BUILD_ID_MAX],
			 __u32 *id_len)
{
	int fd, ret;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	ret = elf_build_id_fd(fd, id, id_len);
	close(fd);
	if (ret)
		pr_err("cannot read the build ID of %s: %s", path,
		       strerror(-ret));
	return ret;
}

/*
 * The UPBI section that requires the libc at libc_path, a path on the
 * target, at the build of libc, the file read for it.
 */
static int compose_binary_id(const char *libc_path, const char *libc, struct replace_out *out)
{
	size_t path_len = strlen(libc_path);
	struct upatch_binary_id h;
	__u8 id[UPATCH_BUILD_ID_MAX];
	__u32 id_len = 0, len;
	__u8 *p;
	int ret;

	if (libc_path[0] != '/' || path_len >= UPATCH_UPROBE_PATH_MAX) {
		pr_err("the libc %s is not an absolute path of less than %u bytes",
		       libc_path, UPATCH_UPROBE_PATH_MAX);
		return -EINVAL;
	}
	ret = libc_build_id(libc, id, &id_len);
	if (ret)
		return ret;
	len = (__u32)(sizeof(h) + path_len + id_len);
	p = xmalloc(len);
	if (!p)
		return -ENOMEM;
	out->binary_id = p;
	out->binary_id_len = len;
	h.path_len = cpu_to_le32((__u32)path_len);
	h.build_id_len = cpu_to_le32(id_len);
	memcpy(p, &h, sizeof(h));
	p += sizeof(h);
	memcpy(p, libc_path, path_len);
	memcpy(p + path_len, id, id_len);
	return 0;
}

/* The SLIB section: the file at lib_path. */
static int compose_section(const char *lib_path, struct replace_out *out)
{
	size_t len = 0;
	int ret;

	ret = read_file(lib_path, UPATCH_FILE_MAX, &out->section, &len);
	if (ret) {
		pr_err("cannot read %s: %s", lib_path, strerror(-ret));
		return ret;
	}
	out->section_len = (__u32)len;
	if (len)
		return 0;
	pr_err("%s is empty", lib_path);
	return -EINVAL;
}

void replace_out_free(struct replace_out *out)
{
	/* read_file() gives a byte more than the file has. */
	xfree(out->section, (size_t)out->section_len + 1);
	xfree(out->binary_id, out->binary_id_len);
	*out = (struct replace_out){};
}

int replace_func_parse(const char *arg, struct replace_func *spec)
{
	const char *func = strchr(arg, ':'), *libc;

	if (!func)
		return -EINVAL;
	libc = strchr(++func, ':');
	if (!libc || func - arg < 2 || libc == func || !libc[1])
		return -EINVAL;
	if (span_to_str(spec->lib_path, sizeof(spec->lib_path), arg, (size_t)(func - 1 - arg)) ||
	    span_to_str(spec->func, sizeof(spec->func), func, (size_t)(libc - func)))
		return -ENAMETOOLONG;
	spec->libc_path = libc + 1;
	return 0;
}

int replace_func_prepare(struct bpf_object *obj, const char *name,
			 const struct replace_func *spec, struct uprobe_source *src,
			 struct replace_out *out)
{
	struct replace_addrs addrs = {};
	struct uprobe_read libc;
	int ret;

	ret = uprobe_source_open(src, spec->libc_path, &libc);
	if (ret) {
		pr_err("cannot open the libc %s: %s", spec->libc_path, strerror(-ret));
		return ret;
	}
	ret = resolve_addrs(spec, libc.path, &addrs);
	if (!ret)
		ret = bake_rodata(obj, name, spec, &addrs);
	if (!ret)
		ret = compose_section(spec->lib_path, out);
	if (!ret)
		ret = compose_binary_id(spec->libc_path, libc.path, out);
	uprobe_read_close(&libc);
	if (ret)
		replace_out_free(out);
	return ret;
}

static int dynamic_soname(Elf *elf, Elf_Scn *scn, const GElf_Shdr *sh,
			  char *buf, size_t cap)
{
	Elf_Data *data = elf_getdata(scn, NULL);
	size_t i, nr;

	if (!data || !sh->sh_entsize)
		return -ENOENT;
	nr = sh->sh_size / sh->sh_entsize;
	for (i = 0; i < nr; i++) {
		const char *soname;
		GElf_Dyn dyn;

		if (!gelf_getdyn(data, (int)i, &dyn))
			return -EINVAL;
		if (dyn.d_tag == DT_NULL)
			break;
		if (dyn.d_tag != DT_SONAME)
			continue;
		soname = elf_strptr(elf, sh->sh_link, dyn.d_un.d_val);
		if (!soname || !soname[0] || strchr(soname, '/'))
			return -EINVAL;
		return strscpy(buf, soname, cap) < 0 ? -ENAMETOOLONG : 0;
	}
	return -ENOENT;
}

/* The DT_SONAME of the library open at fd, which rtld matches names to. */
static int elf_soname(int fd, char *buf, size_t cap)
{
	Elf_Scn *scn = NULL;
	int ret = -ENOENT;
	Elf *elf;

	if (elf_version(EV_CURRENT) == EV_NONE)
		return -EINVAL;
	elf = elf_begin(fd, ELF_C_READ_MMAP, NULL);
	if (!elf || elf_kind(elf) != ELF_K_ELF) {
		ret = -EINVAL;
		goto out;
	}
	while ((scn = elf_nextscn(elf, scn))) {
		GElf_Shdr sh;

		if (!gelf_getshdr(scn, &sh)) {
			ret = -EINVAL;
			break;
		}
		if (sh.sh_type == SHT_DYNAMIC) {
			ret = dynamic_soname(elf, scn, &sh, buf, cap);
			break;
		}
	}
out:
	if (elf)
		elf_end(elf);
	return ret;
}

int replace_lib_prepare(struct bpf_object *obj, const char *name, const char *lib_path,
			struct replace_out *out)
{
	char path[REPLACE_PATH_MAX], soname[REPLACE_NAME_MAX];
	int fd, ret;

	fd = open(lib_path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		ret = -errno;
		pr_err("cannot open %s: %s", lib_path, strerror(-ret));
		return ret;
	}
	ret = elf_soname(fd, soname, sizeof(soname));
	close(fd);
	if (ret == -ENOENT) {
		pr_err("%s has no DT_SONAME", lib_path);
		return ret;
	}
	if (ret == -ENAMETOOLONG) {
		pr_err("the DT_SONAME of %s does not fit the %u bytes the program holds it in",
		       lib_path, REPLACE_NAME_MAX);
		return ret;
	}
	if (ret) {
		pr_err("cannot read the DT_SONAME of %s: %s", lib_path, strerror(-ret));
		return ret;
	}
	ret = installed_path(name, path);
	if (ret)
		return ret;
	ret = rodata_set_str(obj, "replace_lib_path", path, REPLACE_PATH_MAX);
	if (!ret)
		ret = rodata_set_str(obj, "replace_lib_soname", soname, REPLACE_NAME_MAX);
	if (ret) {
		pr_err("cannot set the replacement rodata of %s: %s", name, strerror(-ret));
		return ret;
	}
	ret = compose_section(lib_path, out);
	if (ret)
		replace_out_free(out);
	return ret;
}

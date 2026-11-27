// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A kernel module's .modinfo and appended signature, read from a buffer
 * as the kernel's module loader reads them.
 */

#include <errno.h>
#include <string.h>

#include <shirudo/byteorder.h>
#include <shirudo/string.h>

#include "kmod.h"

#define EHDR_LEN		64u
#define SHDR_LEN		64u
#define SHT_NOBITS		8u
#define SHN_LORESERVE		0xff00u
#define ET_REL			1u
#define ELFCLASS64		2u
#define ELFDATA2LSB		1u
#define MODINFO_SECTION		".modinfo"
#define THIS_MODULE_SECTION	".gnu.linkonce.this_module"
/*
 * The name field of struct module, behind its state and its list_head:
 * MODULE_NAME_LEN bytes, the name the kernel loads the module under.
 */
#define THIS_MODULE_NAME_OFF	24u
#define THIS_MODULE_NAME_LEN	56u

struct elf_view {
	const __u8	*buf;
	size_t		len;
	__u64		shoff;
	__u16		shnum;
	__u64		strtab_off;
	__u64		strtab_len;
};

static bool range_inside(__u64 off, __u64 len, size_t size)
{
	return off <= size && len <= size - off;
}

/*
 * The signature behind the ELF object, which the kernel finds by the
 * marker at the end and the struct module_signature before it, and
 * whose fields it requires as mod_check_sig() does.
 */
static int parse_signature(const __u8 *buf, size_t len, struct kmod *out)
{
	size_t rest, sig_len;
	const __u8 *info;

	out->elf_len = len;
	if (len <= KMOD_SIG_MAGIC_LEN ||
	    memcmp(buf + len - KMOD_SIG_MAGIC_LEN, KMOD_SIG_MAGIC,
		   KMOD_SIG_MAGIC_LEN))
		return 0;
	rest = len - KMOD_SIG_MAGIC_LEN;
	if (rest <= KMOD_SIG_INFO_LEN)
		return -EINVAL;
	info = buf + rest - KMOD_SIG_INFO_LEN;
	sig_len = get_be32(info + 8);
	if (!sig_len || sig_len >= rest - KMOD_SIG_INFO_LEN ||
	    info[2] != KMOD_SIG_PKCS7 || info[0] || info[1] || info[3] ||
	    info[4] || info[5] || info[6] || info[7])
		return -EINVAL;
	out->elf_len = rest - KMOD_SIG_INFO_LEN - sig_len;
	out->sig = info - sig_len;
	out->sig_len = sig_len;
	return 0;
}

static int parse_ehdr(struct elf_view *e)
{
	const __u8 *h = e->buf;
	__u64 shtab_len, strtab_shdr;
	__u16 shstrndx;

	if (e->len < EHDR_LEN || memcmp(h, "\177ELF", 4) ||
	    h[4] != ELFCLASS64 || h[5] != ELFDATA2LSB ||
	    get_le16(h + 16) != ET_REL || get_le16(h + 58) != SHDR_LEN)
		return -EINVAL;
	e->shoff = get_le64(h + 40);
	e->shnum = get_le16(h + 60);
	shstrndx = get_le16(h + 62);
	shtab_len = (__u64)e->shnum * SHDR_LEN;
	if (!e->shnum || e->shnum >= SHN_LORESERVE || shstrndx >= e->shnum ||
	    !range_inside(e->shoff, shtab_len, e->len))
		return -EINVAL;
	strtab_shdr = e->shoff + (__u64)shstrndx * SHDR_LEN;
	e->strtab_off = get_le64(e->buf + strtab_shdr + 24);
	e->strtab_len = get_le64(e->buf + strtab_shdr + 32);
	if (!range_inside(e->strtab_off, e->strtab_len, e->len))
		return -EINVAL;
	return 0;
}

/* Whether a section is named want; -EINVAL for a name off the table. */
static int section_named(const struct elf_view *e, const __u8 *shdr,
			 const char *want, size_t size)
{
	const char *names = (const char *)e->buf + e->strtab_off;
	__u32 name = get_le32(shdr);

	if (name >= e->strtab_len)
		return -EINVAL;
	if (e->strtab_len - name < size)
		return 0;
	return !memcmp(names + name, want, size);
}

/*
 * The one section named want, of size bytes with its NUL, as the
 * kernel's find_any_unique_sec() wants it: NULL in *found where there is
 * none, -EINVAL for two.
 */
static int find_section(const struct elf_view *e, const char *want,
			size_t size, const __u8 **found)
{
	*found = NULL;
	for (__u32 i = 0; i < e->shnum; i++) {
		const __u8 *shdr = e->buf + e->shoff + (__u64)i * SHDR_LEN;
		int ret = section_named(e, shdr, want, size);

		if (ret < 0)
			return ret;
		if (!ret)
			continue;
		if (*found)
			return -EINVAL;
		*found = shdr;
	}
	return 0;
}

/* The bytes of a section, inside the object; NULL for SHT_NOBITS. */
static const __u8 *section_bytes(const struct elf_view *e, const __u8 *shdr,
				 size_t *size)
{
	__u64 off = get_le64(shdr + 24), len = get_le64(shdr + 32);

	if (get_le32(shdr + 4) == SHT_NOBITS || !range_inside(off, len, e->len))
		return NULL;
	*size = len;
	return e->buf + off;
}

/* .modinfo, ending its last entry, or none. */
static int find_modinfo(const struct elf_view *e, const char **modinfo,
			size_t *size)
{
	const __u8 *shdr, *bytes;
	int ret;

	*modinfo = NULL;
	*size = 0;
	ret = find_section(e, MODINFO_SECTION, sizeof(MODINFO_SECTION), &shdr);
	if (ret || !shdr)
		return ret;
	bytes = section_bytes(e, shdr, size);
	if (!bytes || !*size || bytes[*size - 1])
		return -EINVAL;
	*modinfo = (const char *)bytes;
	return 0;
}

/* The name of struct module in .gnu.linkonce.this_module, or none. */
static int find_module_name(const struct elf_view *e, struct kmod *out)
{
	const __u8 *shdr, *bytes;
	size_t size;
	int ret;

	ret = find_section(e, THIS_MODULE_SECTION, sizeof(THIS_MODULE_SECTION),
			   &shdr);
	if (ret || !shdr)
		return ret;
	bytes = section_bytes(e, shdr, &size);
	if (!bytes || size < THIS_MODULE_NAME_OFF + THIS_MODULE_NAME_LEN)
		return -EINVAL;
	out->module_name = (const char *)bytes + THIS_MODULE_NAME_OFF;
	out->module_name_len = strnlen(out->module_name, THIS_MODULE_NAME_LEN);
	return out->module_name_len < THIS_MODULE_NAME_LEN ? 0 : -EINVAL;
}

static void modinfo_tag(const char *entry, size_t len, const char *tag,
			const char **value, size_t *value_len)
{
	size_t tag_len = strlen(tag);

	if (*value || len <= tag_len || memcmp(entry, tag, tag_len) ||
	    entry[tag_len] != '=')
		return;
	*value = entry + tag_len + 1;
	*value_len = len - tag_len - 1;
}

static void parse_modinfo(const char *modinfo, size_t size, struct kmod *out)
{
	const char *livepatch = NULL;
	size_t livepatch_len, i = 0;

	while (i < size) {
		const char *entry = modinfo + i;
		size_t len = strnlen(entry, size - i);

		if (len) {
			modinfo_tag(entry, len, "name", &out->name,
				    &out->name_len);
			modinfo_tag(entry, len, "vermagic", &out->vermagic,
				    &out->vermagic_len);
			modinfo_tag(entry, len, "livepatch", &livepatch,
				    &livepatch_len);
		}
		i += len + 1;
	}
	out->livepatch = livepatch;
}

int kmod_parse(const void *buf, size_t len, struct kmod *out)
{
	struct elf_view e = { .buf = buf };
	const char *modinfo;
	size_t size;
	int ret;

	memset(out, 0, sizeof(*out));
	ret = parse_signature(buf, len, out);
	if (ret)
		goto err;
	e.len = out->elf_len;
	ret = parse_ehdr(&e);
	if (ret)
		goto err;
	ret = find_modinfo(&e, &modinfo, &size);
	if (!ret)
		ret = find_module_name(&e, out);
	if (ret)
		goto err;
	if (modinfo)
		parse_modinfo(modinfo, size, out);
	return 0;
err:
	memset(out, 0, sizeof(*out));
	return ret;
}

bool kmod_names_agree(const struct kmod *m)
{
	return m->name && m->module_name && m->name_len == m->module_name_len &&
	       !memcmp(m->name, m->module_name, m->name_len);
}

bool kmod_name_valid(const char *name, size_t len)
{
	if (!len || len > KMOD_NAME_MAX)
		return false;
	for (size_t i = 0; i < len; i++) {
		__u8 c = name[i];

		if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
		    !(c >= '0' && c <= '9') && c != '_' && c != '-')
			return false;
	}
	return true;
}

int kmod_release(const struct kmod *m, char *out, size_t max)
{
	size_t len;

	if (!m->vermagic || !max)
		return -EINVAL;
	len = span_until(m->vermagic, m->vermagic_len, " ");
	if (!len || len >= max)
		return -EINVAL;
	for (size_t i = 0; i < len; i++)
		if ((__u8)m->vermagic[i] <= ' ' || (__u8)m->vermagic[i] > '~')
			return -EINVAL;
	memcpy(out, m->vermagic, len);
	out[len] = '\0';
	return 0;
}

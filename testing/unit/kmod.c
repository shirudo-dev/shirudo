// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <shirudo/byteorder.h>

#include "kmod.h"
#include "unit.h"

#define SHSTRTAB	"\0.shstrtab\0.modinfo\0.gnu.linkonce.this_module\0"
#define MODINFO_NAME	11
#define THIS_MODULE_NAME 20
#define THIS_MODULE_LEN	128
#define MOD_MAX		1024

/*
 * A relocatable object as modpost leaves one: the ELF header, the section
 * name table, .modinfo, struct module in .gnu.linkonce.this_module with
 * its name at offset 24, and the section headers, null, .shstrtab,
 * .modinfo and .gnu.linkonce.this_module, behind them.
 */
struct mod_image {
	__u8	buf[MOD_MAX];
	size_t	len;
	size_t	shoff;
};

static void put16(__u8 *p, __u16 v)
{
	__le16 le = cpu_to_le16(v);

	memcpy(p, &le, sizeof(le));
}

static void put32(__u8 *p, __u32 v)
{
	__le32 le = cpu_to_le32(v);

	memcpy(p, &le, sizeof(le));
}

static void put64(__u8 *p, __u64 v)
{
	__le64 le = cpu_to_le64(v);

	memcpy(p, &le, sizeof(le));
}

static void section(struct mod_image *m, __u32 idx, __u32 name,
		    __u32 type, __u64 off, __u64 size)
{
	__u8 *sh = m->buf + m->shoff + idx * 64;

	put32(sh, name);
	put32(sh + 4, type);
	put64(sh + 24, off);
	put64(sh + 32, size);
}

static void mod_build(struct mod_image *m, const char *modinfo,
		      size_t modinfo_len)
{
	size_t strtab = 64, info = strtab + sizeof(SHSTRTAB), this;

	memset(m, 0, sizeof(*m));
	memcpy(m->buf, "\177ELF\2\1\1", 7);
	put16(m->buf + 16, 1);			/* ET_REL */
	put16(m->buf + 18, 183);		/* EM_AARCH64 */
	put32(m->buf + 20, 1);
	put16(m->buf + 52, 64);
	put16(m->buf + 58, 64);
	put16(m->buf + 60, 4);
	put16(m->buf + 62, 1);
	memcpy(m->buf + strtab, SHSTRTAB, sizeof(SHSTRTAB));
	memcpy(m->buf + info, modinfo, modinfo_len);
	this = (info + modinfo_len + 7) & ~(size_t)7;
	memcpy(m->buf + this + 24, "livepatch_fix", sizeof("livepatch_fix"));
	m->shoff = this + THIS_MODULE_LEN;
	put64(m->buf + 40, m->shoff);
	section(m, 1, 1, 3, strtab, sizeof(SHSTRTAB));
	section(m, 2, MODINFO_NAME, 1, info, modinfo_len);
	section(m, 3, THIS_MODULE_NAME, 1, this, THIS_MODULE_LEN);
	m->len = m->shoff + 4 * 64;
}

/* Where struct module's name lies in the image mod_build() made. */
static __u8 *module_name_field(struct mod_image *m)
{
	__u64 off;

	memcpy(&off, m->buf + m->shoff + 3 * 64 + 24, sizeof(off));
	return m->buf + le64_to_cpu(off) + 24;
}

static void mod_sign(struct mod_image *m, size_t sig_len)
{
	__u8 *info;

	memset(m->buf + m->len, 0x30, sig_len);
	m->len += sig_len;
	info = m->buf + m->len;
	memset(info, 0, KMOD_SIG_INFO_LEN);
	info[2] = KMOD_SIG_PKCS7;
	put_be32(info + 8, (__u32)sig_len);
	m->len += KMOD_SIG_INFO_LEN;
	memcpy(m->buf + m->len, KMOD_SIG_MAGIC, KMOD_SIG_MAGIC_LEN);
	m->len += KMOD_SIG_MAGIC_LEN;
}

#define LIVEPATCH_INFO \
	"license=GPL\0livepatch=Y\0name=livepatch_fix\0" \
	"vermagic=7.3.0-rc1 SMP preempt mod_unload aarch64\0"

static void livepatch_module_parses(void)
{
	struct mod_image m;
	char release[72];
	struct kmod k;

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	ASSERT_EQ(kmod_parse(m.buf, m.len, &k), 0);
	EXPECT_TRUE(k.livepatch);
	EXPECT_UEQ(k.elf_len, m.len);
	EXPECT_TRUE(!k.sig);
	ASSERT_TRUE(k.name);
	EXPECT_TRUE(k.name_len == 13 && !memcmp(k.name, "livepatch_fix", 13));
	EXPECT_TRUE(kmod_names_agree(&k));
	ASSERT_EQ(kmod_release(&k, release, sizeof(release)), 0);
	EXPECT_STREQ(release, "7.3.0-rc1");
	EXPECT_EQ(kmod_release(&k, release, 9), -EINVAL);
}

static void signature_is_behind_the_object(void)
{
	struct mod_image m;
	struct kmod k;
	size_t elf_len;

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	elf_len = m.len;
	mod_sign(&m, 40);
	ASSERT_EQ(kmod_parse(m.buf, m.len, &k), 0);
	EXPECT_UEQ(k.elf_len, elf_len);
	EXPECT_TRUE(k.sig == m.buf + elf_len);
	EXPECT_UEQ(k.sig_len, 40);
	EXPECT_TRUE(k.livepatch);
}

static void malformed_signature_is_refused(void)
{
	struct mod_image m;
	struct kmod k;
	size_t info;

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	mod_sign(&m, 40);
	info = m.len - KMOD_SIG_MAGIC_LEN - KMOD_SIG_INFO_LEN;
	m.buf[info + 2] = 1;
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);
	m.buf[info + 2] = KMOD_SIG_PKCS7;
	m.buf[info + 3] = 1;
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);
	m.buf[info + 3] = 0;
	put_be32(m.buf + info + 8, (__u32)info);
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);
	put_be32(m.buf + info + 8, 0);
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);
	EXPECT_TRUE(!k.name && !k.sig);
}

static void module_takes_the_first_of_each_tag(void)
{
	static const char info[] =
		"\0\0name=first\0livepatchx=Y\0name=second\0";
	struct mod_image m;
	char release[8];
	struct kmod k;

	mod_build(&m, info, sizeof(info));
	ASSERT_EQ(kmod_parse(m.buf, m.len, &k), 0);
	EXPECT_TRUE(k.name_len == 5 && !memcmp(k.name, "first", 5));
	EXPECT_FALSE(k.livepatch);
	EXPECT_TRUE(!k.vermagic);
	EXPECT_EQ(kmod_release(&k, release, sizeof(release)), -EINVAL);
}

static void object_is_strict(void)
{
	static const char unterminated[] = { 'n', 'a', 'm', 'e', '=', 'x' };
	struct mod_image m;
	struct kmod k;

	mod_build(&m, unterminated, sizeof(unterminated));
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	section(&m, 1, MODINFO_NAME, 3, 64, sizeof(SHSTRTAB));
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	put16(m.buf + 16, 3);			/* ET_DYN */
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	m.buf[4] = 1;				/* ELFCLASS32 */
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	EXPECT_EQ(kmod_parse(m.buf, m.len - 1, &k), -EINVAL);

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	put16(m.buf + 62, 4);
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	section(&m, 2, MODINFO_NAME, 8, 0, 8);	/* SHT_NOBITS */
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	section(&m, 2, 4096, 1, 0, 8);
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);
	EXPECT_TRUE(!k.name);
}

static void module_name_is_the_one_struct_module_holds(void)
{
	struct mod_image m;
	struct kmod k;

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	module_name_field(&m)[0] = 'L';
	ASSERT_EQ(kmod_parse(m.buf, m.len, &k), 0);
	EXPECT_TRUE(k.module_name_len == 13);
	EXPECT_FALSE(kmod_names_agree(&k));

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	memset(module_name_field(&m), 'x', 56);
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	section(&m, 3, THIS_MODULE_NAME, 1, 64, 79);
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	section(&m, 2, THIS_MODULE_NAME, 1, 64, THIS_MODULE_LEN);
	EXPECT_EQ(kmod_parse(m.buf, m.len, &k), -EINVAL);

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	section(&m, 3, 1, 3, 64, sizeof(SHSTRTAB));
	ASSERT_EQ(kmod_parse(m.buf, m.len, &k), 0);
	EXPECT_TRUE(!k.module_name);
	EXPECT_FALSE(kmod_names_agree(&k));
}

static void module_without_modinfo_has_no_tags(void)
{
	struct mod_image m;
	struct kmod k;

	mod_build(&m, LIVEPATCH_INFO, sizeof(LIVEPATCH_INFO));
	section(&m, 2, 1, 1, 64, 8);
	ASSERT_EQ(kmod_parse(m.buf, m.len, &k), 0);
	EXPECT_TRUE(!k.name && !k.vermagic && !k.livepatch);
}

static void name_is_one_sysfs_takes(void)
{
	char longest[KMOD_NAME_MAX + 1];

	memset(longest, 'a', sizeof(longest));
	EXPECT_TRUE(kmod_name_valid("livepatch_fix-2", 15));
	EXPECT_TRUE(kmod_name_valid(longest, KMOD_NAME_MAX));
	EXPECT_FALSE(kmod_name_valid(longest, KMOD_NAME_MAX + 1));
	EXPECT_FALSE(kmod_name_valid("", 0));
	EXPECT_FALSE(kmod_name_valid("../x", 4));
	EXPECT_FALSE(kmod_name_valid("a.b", 3));
	EXPECT_FALSE(kmod_name_valid("a\0b", 3));
}

static const struct unit_case cases[] = {
	UNIT_CASE(livepatch_module_parses),
	UNIT_CASE(signature_is_behind_the_object),
	UNIT_CASE(malformed_signature_is_refused),
	UNIT_CASE(module_takes_the_first_of_each_tag),
	UNIT_CASE(object_is_strict),
	UNIT_CASE(module_name_is_the_one_struct_module_holds),
	UNIT_CASE(module_without_modinfo_has_no_tags),
	UNIT_CASE(name_is_one_sysfs_takes),
	{}
};

UNIT_SUITE(kmod, cases);

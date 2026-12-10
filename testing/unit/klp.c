// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include <shirudo/byteorder.h>

#include "hex.h"
#include "kernel_build_id.h"
#include "klp.h"
#include "unit.h"

#define FILE_MAX	4096
#define MOD_MAX		1024

struct buf {
	__u8	b[FILE_MAX];
	size_t	len;
};

static size_t put(struct buf *f, const void *p, size_t len)
{
	size_t off = f->len;

	memcpy(f->b + off, p, len);
	f->len += len;
	return off;
}

static void pad8(struct buf *f)
{
	while (f->len % 8)
		f->b[f->len++] = 0;
}

static void le16_at(__u8 *p, __u16 v)
{
	__le16 le = cpu_to_le16(v);

	memcpy(p, &le, sizeof(le));
}

static void le32_at(__u8 *p, __u32 v)
{
	__le32 le = cpu_to_le32(v);

	memcpy(p, &le, sizeof(le));
}

static void le64_at(__u8 *p, __u64 v)
{
	__le64 le = cpu_to_le64(v);

	memcpy(p, &le, sizeof(le));
}

#define MODINFO "livepatch=Y\0name=livepatch_fix\0vermagic=7.3.0 SMP\0"
#define SHSTRTAB "\0.shstrtab\0.modinfo\0.gnu.linkonce.this_module\0"
#define THIS_MODULE_LEN	128

/* A livepatch module as modpost leaves one, signed or not. */
static size_t module(__u8 *m, bool signed_one, const char *info,
		     size_t info_len)
{
	size_t strtab = 64, inf = strtab + sizeof(SHSTRTAB), this, shoff, len;

	memset(m, 0, MOD_MAX);
	memcpy(m, "\177ELF\2\1\1", 7);
	le16_at(m + 16, 1);
	le16_at(m + 58, 64);
	le16_at(m + 60, 4);
	le16_at(m + 62, 1);
	memcpy(m + strtab, SHSTRTAB, sizeof(SHSTRTAB));
	memcpy(m + inf, info, info_len);
	this = (inf + info_len + 7) & ~(size_t)7;
	memcpy(m + this + 24, "livepatch_fix", sizeof("livepatch_fix"));
	shoff = this + THIS_MODULE_LEN;
	le64_at(m + 40, shoff);
	le32_at(m + shoff + 64, 1);
	le32_at(m + shoff + 68, 3);
	le64_at(m + shoff + 64 + 24, strtab);
	le64_at(m + shoff + 64 + 32, sizeof(SHSTRTAB));
	le32_at(m + shoff + 128, 11);
	le32_at(m + shoff + 132, 1);
	le64_at(m + shoff + 128 + 24, inf);
	le64_at(m + shoff + 128 + 32, info_len);
	le32_at(m + shoff + 192, 20);
	le32_at(m + shoff + 196, 1);
	le64_at(m + shoff + 192 + 24, this);
	le64_at(m + shoff + 192 + 32, THIS_MODULE_LEN);
	len = shoff + 4 * 64;
	if (!signed_one)
		return len;
	memset(m + len, 0x30, 8);
	len += 8;
	memset(m + len, 0, KMOD_SIG_INFO_LEN);
	m[len + 2] = KMOD_SIG_PKCS7;
	put_be32(m + len + 8, 8);
	len += KMOD_SIG_INFO_LEN;
	memcpy(m + len, KMOD_SIG_MAGIC, KMOD_SIG_MAGIC_LEN);
	return len + KMOD_SIG_MAGIC_LEN;
}

struct build {
	__u8	id[UPATCH_BUILD_ID_MAX];
	size_t	id_len;
	bool	signed_one;
};

/* A klp load named fix with a build for each kernel given. */
static void klp_upatch(struct buf *f, const struct build *b, __u32 n)
{
	struct upatch_signed_section dir[3] = {};
	struct upatch_signed_trailer tr = {};
	struct upatch_klp_header kh = {};
	struct upatch_header h = {};
	char name[UPATCH_NAME_MAX] = "fix";
	size_t data, table, name_off, type_off, dir_off;
	__le32 type = cpu_to_le32(UPATCH_TYPE_KLP);
	__u8 m[MOD_MAX];

	f->len = 0;
	put(f, &h, sizeof(h));
	put(f, "signatur", 8);
	data = f->len;
	kh.magic = cpu_to_le32(UPATCH_KLP_MAGIC);
	kh.version = cpu_to_le32(UPATCH_KLP_VERSION);
	kh.flags = cpu_to_le32(UPATCH_KLP_REPLACE);
	kh.nr_builds = cpu_to_le32(n);
	put(f, &kh, sizeof(kh));
	table = f->len;
	f->len += n * sizeof(struct upatch_klp_build);
	memset(f->b + table, 0, n * sizeof(struct upatch_klp_build));
	for (__u32 i = 0; i < n; i++) {
		struct upatch_klp_build e = {};
		size_t mod_len = module(m, b[i].signed_one, MODINFO,
					sizeof(MODINFO));

		memcpy(e.build_id, b[i].id, b[i].id_len);
		e.build_id_len = cpu_to_le32((__u32)b[i].id_len);
		memcpy(e.release, "7.3.0", 6);
		pad8(f);
		e.module_off = cpu_to_le32((__u32)(f->len - data));
		e.module_len = cpu_to_le32((__u32)mod_len);
		put(f, m, mod_len);
		memcpy(f->b + table + i * sizeof(e), &e, sizeof(e));
	}
	dir[1].tag = cpu_to_le32(UPATCH_SECTION_KLP);
	dir[1].len = cpu_to_le32((__u32)(f->len - data));
	pad8(f);
	name_off = put(f, name, sizeof(name));
	type_off = put(f, &type, sizeof(type));
	pad8(f);
	dir[0].tag = cpu_to_le32(UPATCH_SECTION_NAME);
	dir[0].off = cpu_to_le32((__u32)(name_off - data));
	dir[0].len = cpu_to_le32(UPATCH_NAME_MAX);
	dir[2].tag = cpu_to_le32(UPATCH_SECTION_TYPE);
	dir[2].off = cpu_to_le32((__u32)(type_off - data));
	dir[2].len = cpu_to_le32(sizeof(type));
	dir_off = put(f, dir, sizeof(dir));
	tr.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC);
	tr.version = cpu_to_le32(UPATCH_SIGNED_VERSION);
	tr.dir_off = cpu_to_le32((__u32)(dir_off - data));
	tr.nr_sections = cpu_to_le32(3);
	put(f, &tr, sizeof(tr));
	h.magic = cpu_to_le64(UPATCH_MAGIC);
	h.version = cpu_to_le32(UPATCH_VERSION);
	h.type = cpu_to_le32(UPATCH_TYPE_KLP);
	memcpy(h.name, name, sizeof(name));
	h.signature_off = cpu_to_le32(sizeof(h));
	h.signature_len = cpu_to_le32(8);
	h.data_off = cpu_to_le32((__u32)data);
	h.data_len = cpu_to_le32((__u32)(f->len - data));
	memcpy(f->b, &h, sizeof(h));
}

/* The running kernel's build ID, or a skip where it cannot be read. */
static void running_id(struct build *b)
{
	char hex[KERNEL_BUILD_ID_STRING_MAX];

	if (kernel_build_id_read(hex))
		unit_skip("cannot read /sys/kernel/notes");
	ASSERT_EQ(hex_decode_max(hex, b->id, sizeof(b->id), &b->id_len), 0);
	b->signed_one = true;
}

static void build_for_the_running_kernel_is_taken(void)
{
	struct build b[2] = { { .id = { 0xee }, .id_len = 20,
				.signed_one = true } };
	struct klp_module m;
	struct upatch u;
	struct buf f;

	running_id(&b[1]);
	klp_upatch(&f, b, 2);
	ASSERT_EQ(upatch_open_memory(f.b, f.len, &u), 0);
	ASSERT_EQ(klp_module_running(&u, &m), 0);
	EXPECT_STREQ(m.name, "livepatch_fix");
	EXPECT_STREQ(m.release, "7.3.0");
	EXPECT_TRUE(m.kmod.livepatch && m.kmod.sig);
	upatch_close(&u);
}

static void upatch_without_that_build_is_dormant(void)
{
	struct build b[1] = { { .id = { 0xee }, .id_len = 20,
				.signed_one = true } };
	struct klp_module m;
	struct upatch u;
	struct buf f;

	klp_upatch(&f, b, 1);
	ASSERT_EQ(upatch_open_memory(f.b, f.len, &u), 0);
	EXPECT_EQ(klp_module_running(&u, &m), -ENOENT);
	upatch_close(&u);
}

static void unsigned_module_is_refused(void)
{
	struct build b[1];
	struct klp_module m;
	struct upatch u;
	struct buf f;

	running_id(&b[0]);
	b[0].signed_one = false;
	klp_upatch(&f, b, 1);
	ASSERT_EQ(upatch_open_memory(f.b, f.len, &u), 0);
	EXPECT_EQ(klp_module_running(&u, &m), -EBADMSG);
	upatch_close(&u);
}

static void no_signer_takes_no_module(void)
{
	struct build b[1];
	struct klp_module m;
	struct upatch u;
	struct buf f;

	running_id(&b[0]);
	klp_upatch(&f, b, 1);
	ASSERT_EQ(upatch_open_memory(f.b, f.len, &u), 0);
	ASSERT_EQ(klp_module_running(&u, &m), 0);
	EXPECT_EQ(klp_module_signed_by(&m, NULL, 0), -EKEYREJECTED);
	upatch_close(&u);
}

static void absent_livepatch_is_not_present(void)
{
	EXPECT_EQ(klp_patch_present("shirudo_unit_no_such_livepatch"), 0);
}

static int count_unbacked(const char *module, void *ctx)
{
	(*(int *)ctx)++;
	return 0;
}

/* Every livepatch of a host shirudo does not run on is unbacked. */
static void livepatches_without_an_archive_are_unbacked(void)
{
	int seen = 0, n = klp_unbacked(count_unbacked, &seen);

	ASSERT_TRUE(n >= 0);
	EXPECT_EQ(n, seen);
}

static const struct unit_case cases[] = {
	UNIT_CASE(build_for_the_running_kernel_is_taken),
	UNIT_CASE(upatch_without_that_build_is_dormant),
	UNIT_CASE(unsigned_module_is_refused),
	UNIT_CASE(no_signer_takes_no_module),
	UNIT_CASE(absent_livepatch_is_not_present),
	UNIT_CASE(livepatches_without_an_archive_are_unbacked),
	{}
};

UNIT_SUITE(klp, cases);

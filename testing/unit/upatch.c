// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <string.h>

#include <shirudo/string.h>

#include "unit.h"
#include "upatch.h"
#include "upatch_test.h"

#define ONE_PROG_LEN \
	(sizeof(struct upatch_prog_metadata) + sizeof(struct upatch_prog_entry))

static void one_raw_tracepoint(__u8 *buf, __u32 nr_maps)
{
	struct upatch_prog_metadata md = {};
	struct upatch_prog_entry prog = {};

	md.magic = cpu_to_le32(UPATCH_PROG_MAGIC);
	md.version = cpu_to_le32(UPATCH_PROG_VERSION);
	md.nr_progs = cpu_to_le32(1);
	md.nr_maps = cpu_to_le32(nr_maps);
	prog.role = cpu_to_le32(UPATCH_PROG_ROLE_ATTACH);
	prog.kind = cpu_to_le32(UPATCH_ATTACH_RAW_TRACEPOINT);
	memcpy(buf, &md, sizeof(md));
	memcpy(buf + sizeof(md), &prog, sizeof(prog));
}

static void prog_specs_take_the_signed_counts(void)
{
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];

	one_raw_tracepoint(buf, 3);
	ASSERT_EQ(prog_specs_parse(buf, sizeof(buf), 3, 1, &specs), 0);
	ASSERT_TRUE(specs);
	EXPECT_UEQ(specs[0].role, UPATCH_PROG_ROLE_ATTACH);
	EXPECT_UEQ(specs[0].kind, UPATCH_ATTACH_RAW_TRACEPOINT);
	EXPECT_EQ(specs[0].target_fd, -1);
	prog_specs_free(specs, 1);
}

static void prog_specs_refuse_another_header_count(void)
{
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];

	one_raw_tracepoint(buf, 3);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 4, 1, &specs), -EINVAL);
	EXPECT_FALSE(specs);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 2, 1, &specs), -EINVAL);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 3, 2, &specs), -EINVAL);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 3, 0, &specs), -EINVAL);
	EXPECT_FALSE(specs);
}

#define KPROBE_BLOCK_LEN \
	(sizeof(struct upatch_kprobe_targets) + \
	 sizeof(struct upatch_kprobe_target))
#define KPROBE_NAMES_MAX	16

/* Metadata of one program whose UPKS block holds the given names. */
static __u32 one_kprobe_multi(__u8 *buf, __u32 kind, const char *names,
			      __u32 names_len, __u32 nr_syms)
{
	struct upatch_kprobe_targets targets = {};
	struct upatch_kprobe_target record = {};
	struct upatch_prog_entry prog;
	__u8 *cursor = buf + ONE_PROG_LEN;

	one_raw_tracepoint(buf, 0);
	memcpy(&prog, buf + sizeof(struct upatch_prog_metadata), sizeof(prog));
	prog.kind = cpu_to_le32(kind);
	memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
	targets.magic = cpu_to_le32(UPATCH_KPROBE_TARGET_MAGIC);
	targets.version = cpu_to_le32(UPATCH_KPROBE_TARGET_VERSION);
	targets.nr_targets = cpu_to_le32(1);
	record.nr_syms = cpu_to_le32(nr_syms);
	record.syms_len = cpu_to_le32(names_len);
	memcpy(cursor, &targets, sizeof(targets));
	cursor += sizeof(targets);
	memcpy(cursor, &record, sizeof(record));
	cursor += sizeof(record);
	memcpy(cursor, names, names_len);
	return (__u32)(ONE_PROG_LEN + KPROBE_BLOCK_LEN + names_len);
}

static int parse_one(const __u8 *buf, __u32 len)
{
	struct prog_spec *specs = NULL;
	int ret;

	ret = prog_specs_parse(buf, len, 0, 1, &specs);
	if (!ret)
		prog_specs_free(specs, 1);
	else
		EXPECT_FALSE(specs);
	return ret;
}

static void kprobe_multi_names_are_parsed_in_order(void)
{
	__u8 buf[ONE_PROG_LEN + KPROBE_BLOCK_LEN + KPROBE_NAMES_MAX];
	struct prog_spec *specs = NULL;
	__u32 len;

	len = one_kprobe_multi(buf, UPATCH_ATTACH_KRETPROBE_MULTI, "vfs_a\0vfs_b", 12, 2);
	ASSERT_EQ(prog_specs_parse(buf, len, 0, 1, &specs), 0);
	EXPECT_UEQ(specs[0].kind, UPATCH_ATTACH_KRETPROBE_MULTI);
	ASSERT_UEQ(specs[0].nr_kprobe_syms, 2);
	EXPECT_STREQ(specs[0].kprobe_syms[0], "vfs_a");
	EXPECT_STREQ(specs[0].kprobe_syms[1], "vfs_b");
	prog_specs_free(specs, 1);
}

static void kprobe_multi_refuses_a_malformed_list(void)
{
	__u8 buf[ONE_PROG_LEN + KPROBE_BLOCK_LEN + KPROBE_NAMES_MAX];
	const __u32 k = UPATCH_ATTACH_KPROBE_MULTI;
	__u32 len;

	len = one_kprobe_multi(buf, k, "b\0a", 4, 2);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "a\0a", 4, 2);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "a\0b", 4, 1);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "a", 2, 0);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "a*", 3, 1);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "\0a", 3, 1);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "abc", 3, 1);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
}

static void kprobe_multi_block_is_exact(void)
{
	__u8 buf[ONE_PROG_LEN + KPROBE_BLOCK_LEN + KPROBE_NAMES_MAX];
	struct upatch_prog_entry prog;
	__u32 len;

	len = one_kprobe_multi(buf, UPATCH_ATTACH_KPROBE_MULTI, "a", 2, 1);
	EXPECT_EQ(parse_one(buf, len), 0);
	EXPECT_EQ(parse_one(buf, ONE_PROG_LEN), -EINVAL);
	EXPECT_EQ(parse_one(buf, len - 1), -EINVAL);
	EXPECT_EQ(parse_one(buf, len + 1), -EINVAL);

	buf[ONE_PROG_LEN] ^= 1;
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	buf[ONE_PROG_LEN] ^= 1;

	memcpy(&prog, buf + sizeof(struct upatch_prog_metadata), sizeof(prog));
	prog.target[0] = 'a';
	memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	prog.target[0] = '\0';
	prog.offset = cpu_to_le64(1);
	memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
}

/*
 * One usdt program at /b with two sites, 0x10 and 0x20, the first taking
 * spec 1 and a semaphore at 0x3000, the second spec 0; spec 0 has no
 * args and spec 1 reads x86-64's rdi.
 */
struct usdt_md {
	__u8	buf[1024];
	__u32	len;
	__u32	block;		/* where the UPUS block starts */
	__u32	arg;		/* where the arg of spec 1 starts */
	__u32	site;		/* where the first site starts */
};

static void put(struct usdt_md *md, const void *p, size_t n)
{
	memcpy(md->buf + md->len, p, n);
	md->len += (__u32)n;
}

static void one_usdt(struct usdt_md *md)
{
	struct upatch_uprobe_targets uput = {
		.magic = cpu_to_le32(UPATCH_UPROBE_TARGET_MAGIC),
		.version = cpu_to_le32(UPATCH_UPROBE_TARGET_VERSION),
		.nr_targets = cpu_to_le32(1),
	};
	struct upatch_uprobe_target record = {
		.path_len = cpu_to_le32(2),
		.build_id_len = cpu_to_le32(1),
		.nr_offsets = cpu_to_le32(2),
	};
	struct upatch_usdt_specs header = {
		.magic = cpu_to_le32(UPATCH_USDT_MAGIC),
		.version = cpu_to_le32(UPATCH_USDT_VERSION),
		.machine = cpu_to_le32(USDT_EM_X86_64),
		.nr_specs = cpu_to_le32(2),
		.nr_targets = cpu_to_le32(1),
	};
	struct upatch_usdt_spec none = {}, one = { .nr_args = cpu_to_le32(1) };
	struct upatch_usdt_arg rdi = {
		.type = USDT_ARG_REG, .size = 8, .reg = USDT_X86_RDI,
	};
	struct upatch_usdt_target target = { .nr_sites = cpu_to_le32(2) };
	struct upatch_usdt_site first = {
		.spec_id = cpu_to_le32(1), .ref_ctr_offset = cpu_to_le64(0x3000),
	};
	struct upatch_usdt_site second = {};
	__le64 off0 = cpu_to_le64(0x10), off1 = cpu_to_le64(0x20);
	struct upatch_prog_entry prog;

	memset(md, 0, sizeof(*md));
	one_raw_tracepoint(md->buf, 0);
	memcpy(&prog, md->buf + sizeof(struct upatch_prog_metadata), sizeof(prog));
	prog.kind = cpu_to_le32(UPATCH_ATTACH_USDT);
	memcpy(prog.target, "app:req", sizeof("app:req"));
	memcpy(md->buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
	md->len = ONE_PROG_LEN;
	put(md, &uput, sizeof(uput));
	put(md, &record, sizeof(record));
	put(md, "/b", 2);
	put(md, "\xab", 1);
	put(md, &off0, sizeof(off0));
	put(md, &off1, sizeof(off1));
	md->block = md->len;
	put(md, &header, sizeof(header));
	put(md, &none, sizeof(none));
	put(md, &one, sizeof(one));
	md->arg = md->len;
	put(md, &rdi, sizeof(rdi));
	put(md, &target, sizeof(target));
	md->site = md->len;
	put(md, &first, sizeof(first));
	put(md, &second, sizeof(second));
}

static void set_prog(struct usdt_md *md, __u32 kind, __u64 offset)
{
	struct upatch_prog_entry prog;

	memcpy(&prog, md->buf + sizeof(struct upatch_prog_metadata), sizeof(prog));
	prog.kind = cpu_to_le32(kind);
	prog.offset = cpu_to_le64(offset);
	memcpy(md->buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
}

static void usdt_specs_and_sites_are_parsed(void)
{
	struct prog_spec *specs = NULL;
	struct usdt_md md;

	one_usdt(&md);
	ASSERT_EQ(prog_specs_parse(md.buf, md.len, 0, 1, &specs), 0);
	EXPECT_UEQ(specs[0].kind, UPATCH_ATTACH_USDT);
	EXPECT_STREQ(specs[0].target, "app:req");
	EXPECT_STREQ(specs[0].uprobe_path, "/b");
	ASSERT_UEQ(specs[0].nr_uprobe_offsets, 2);
	EXPECT_UEQ(specs[0].usdt_machine, USDT_EM_X86_64);
	ASSERT_UEQ(specs[0].nr_usdt_specs, 2);
	EXPECT_UEQ(specs[0].usdt_specs[0].nr_args, 0);
	ASSERT_UEQ(specs[0].usdt_specs[1].nr_args, 1);
	EXPECT_UEQ(specs[0].usdt_specs[1].args[0].type, USDT_ARG_REG);
	EXPECT_UEQ(specs[0].usdt_specs[1].args[0].reg, USDT_X86_RDI);
	EXPECT_UEQ(specs[0].usdt_specs[1].args[0].size, 8);
	EXPECT_UEQ(specs[0].usdt_spec_ids[0], 1);
	EXPECT_UEQ(specs[0].usdt_ref_ctr_offsets[0], 0x3000);
	EXPECT_UEQ(specs[0].usdt_spec_ids[1], 0);
	EXPECT_UEQ(specs[0].usdt_ref_ctr_offsets[1], 0);
	prog_specs_free(specs, 1);
}

static void usdt_block_is_exact(void)
{
	struct usdt_md md;

	one_usdt(&md);
	EXPECT_EQ(parse_one(md.buf, md.len), 0);
	EXPECT_EQ(parse_one(md.buf, md.block), -EINVAL);
	EXPECT_EQ(parse_one(md.buf, md.len - 1), -EINVAL);
	EXPECT_EQ(parse_one(md.buf, md.len + 1), -EINVAL);
}

/* Each field of the block, changed, refuses the whole metadata. */
static void usdt_block_refuses_what_it_does_not_know(void)
{
	enum { BLOCK, ARG, SITE };
	static const struct {
		size_t	off;
		int	from;
		__u8	value;
	} edits[] = {
		{ offsetof(struct upatch_usdt_specs, magic), BLOCK, 0 },
		{ offsetof(struct upatch_usdt_specs, version), BLOCK, 2 },
		{ offsetof(struct upatch_usdt_specs, machine), BLOCK, 40 },	/* EM_ARM */
		{ offsetof(struct upatch_usdt_specs, nr_specs), BLOCK, 0 },
		{ offsetof(struct upatch_usdt_specs, nr_targets), BLOCK, 2 },
		{ offsetof(struct upatch_usdt_specs, reserved), BLOCK, 1 },
		{ offsetof(struct upatch_usdt_arg, type), ARG, 4 },
		{ offsetof(struct upatch_usdt_arg, size), ARG, 3 },
		{ offsetof(struct upatch_usdt_arg, is_signed), ARG, 2 },
		{ offsetof(struct upatch_usdt_arg, scale_shift), ARG, 1 },
		{ offsetof(struct upatch_usdt_arg, reg), ARG, USDT_X86_NR_REGS },
		{ offsetof(struct upatch_usdt_arg, idx_reg), ARG, 1 },
		{ offsetof(struct upatch_usdt_arg, reserved), ARG, 1 },
		{ offsetof(struct upatch_usdt_arg, val_off), ARG, 1 },
		{ offsetof(struct upatch_usdt_site, spec_id), SITE, 2 },
		{ offsetof(struct upatch_usdt_site, reserved), SITE, 1 },
	};
	struct usdt_md md;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(edits); i++) {
		__u32 base;

		one_usdt(&md);
		base = edits[i].from == BLOCK ? md.block : edits[i].from == ARG ? md.arg : md.site;
		md.buf[base + edits[i].off] = edits[i].value;
		EXPECT_EQ(parse_one(md.buf, md.len), -EINVAL);
	}
}

/* Only x86-64 has a scaled index. */
static void usdt_scaled_index_is_x86_alone(void)
{
	struct upatch_usdt_arg sib = {
		.type = USDT_ARG_SIB, .size = 8, .scale_shift = 3,
		.reg = USDT_X86_RBP, .idx_reg = USDT_X86_RAX,
	};
	struct usdt_md md;

	one_usdt(&md);
	memcpy(md.buf + md.arg, &sib, sizeof(sib));
	EXPECT_EQ(parse_one(md.buf, md.len), 0);
	md.buf[md.block + offsetof(struct upatch_usdt_specs, machine)] = (__u8)USDT_EM_AARCH64;
	EXPECT_EQ(parse_one(md.buf, md.len), -EINVAL);
}

/* A UPUS block is there for usdt programs, and always with one. */
static void usdt_block_belongs_to_usdt_programs(void)
{
	struct usdt_md md;

	one_usdt(&md);
	set_prog(&md, UPATCH_ATTACH_UPROBE_MULTI, 0);
	EXPECT_EQ(parse_one(md.buf, md.len), -EINVAL);
	EXPECT_EQ(parse_one(md.buf, md.block), 0);

	one_usdt(&md);
	EXPECT_EQ(parse_one(md.buf, md.block), -EINVAL);
	set_prog(&md, UPATCH_ATTACH_USDT, 1);
	EXPECT_EQ(parse_one(md.buf, md.len), -EINVAL);
}

static bool path_valid(const char *path)
{
	return policy_path_valid(path, strlen(path) + 1);
}

static void policy_path_takes_a_wildcard_in_its_last_component(void)
{
	EXPECT_TRUE(path_valid("/usr/sbin/httpd"));
	EXPECT_TRUE(path_valid("/httpd"));
	EXPECT_TRUE(path_valid("/usr/sbin/php-fpm*"));
	EXPECT_TRUE(path_valid("/usr/sbin/*fpm?.?"));
	EXPECT_TRUE(path_valid("/*"));
	EXPECT_FALSE(path_valid(""));
	EXPECT_FALSE(path_valid("usr/sbin/httpd"));
	EXPECT_FALSE(path_valid("/"));
	EXPECT_FALSE(path_valid("/usr/sbin/"));
	EXPECT_FALSE(path_valid("/usr/sbin/php-fpm*/"));
	EXPECT_FALSE(path_valid("/opt/*/bin/app"));
	EXPECT_FALSE(path_valid("/opt/app?/bin/app"));
	EXPECT_FALSE(path_valid("/*/*"));
}

static void policy_path_ends_within_its_buffer_and_its_limit(void)
{
	char path[2 * (UPATCH_POLICY_PATH_LEN_MAX + 1)];

	memset(path, 'a', sizeof(path));
	path[0] = '/';
	EXPECT_FALSE(policy_path_valid(path, sizeof(path)));
	EXPECT_FALSE(policy_path_valid(path, 0));
	path[UPATCH_POLICY_PATH_LEN_MAX] = '\0';
	EXPECT_TRUE(policy_path_valid(path, sizeof(path)));
	EXPECT_FALSE(policy_path_valid(path, UPATCH_POLICY_PATH_LEN_MAX));
	path[UPATCH_POLICY_PATH_LEN_MAX] = 'a';
	path[UPATCH_POLICY_PATH_LEN_MAX + 1] = '\0';
	EXPECT_FALSE(policy_path_valid(path, sizeof(path)));
}

static void policy_path_pattern_is_the_last_component_with_a_wildcard(void)
{
	static const char literal[] = "/usr/sbin/httpd";
	static const char pattern[] = "/usr/sbin/php-fpm*";
	static const char in_root[] = "/v?";

	EXPECT_TRUE(!policy_path_pattern(literal));
	EXPECT_STREQ(policy_path_pattern(pattern), "php-fpm*");
	EXPECT_TRUE(policy_path_pattern(pattern) == pattern + 10);
	EXPECT_STREQ(policy_path_pattern(in_root), "v?");
}

static void kprobe_sym_is_one_plain_name(void)
{
	char name[UPATCH_KPROBE_SYM_MAX + 1];

	EXPECT_TRUE(kprobe_sym_valid("vfs_read", 8));
	EXPECT_TRUE(kprobe_sym_valid("foo.cold.1", 10));
	EXPECT_FALSE(kprobe_sym_valid("", 0));
	EXPECT_FALSE(kprobe_sym_valid("a,b", 3));
	EXPECT_FALSE(kprobe_sym_valid("a*", 2));
	EXPECT_FALSE(kprobe_sym_valid("a?", 2));
	EXPECT_FALSE(kprobe_sym_valid("a|b", 3));
	EXPECT_FALSE(kprobe_sym_valid("a b", 3));
	EXPECT_FALSE(kprobe_sym_valid("a\n", 2));
	EXPECT_FALSE(kprobe_sym_valid("a\x7f", 2));
	EXPECT_FALSE(kprobe_sym_valid("a\xc3", 2));
	memset(name, 'a', sizeof(name));
	EXPECT_TRUE(kprobe_sym_valid(name, UPATCH_KPROBE_SYM_MAX - 1));
	EXPECT_FALSE(kprobe_sym_valid(name, UPATCH_KPROBE_SYM_MAX));
}

static void header_name_is_terminated(void)
{
	char out[UPATCH_NAME_MAX + 1];
	struct upatch u = {};

	memcpy(u.hdr.name, "kernel-obs", 10);
	upatch_header_name(&u, out);
	EXPECT_STREQ(out, "kernel-obs");
	memset(u.hdr.name, 'a', sizeof(u.hdr.name));
	upatch_header_name(&u, out);
	EXPECT_EQ(strlen(out), UPATCH_NAME_MAX);
}

static void prog_name_is_what_the_kernel_takes(void)
{
	char out[16];
	struct upatch u = {};

	memcpy(u.hdr.name, "fix-cve.2026", 12);
	upatch_prog_name(&u, out, sizeof(out));
	EXPECT_STREQ(out, "fix_cve.2026");
	memset(u.hdr.name, 'a', sizeof(u.hdr.name));
	upatch_prog_name(&u, out, sizeof(out));
	EXPECT_EQ(strlen(out), 15);
}

static void name_signed_is_the_header_name(void)
{
	char signed_name[UPATCH_NAME_MAX] = "fix";
	struct upatch u = {};

	memcpy(u.hdr.name, "fix", 3);
	u.map = (const __u8 *)signed_name;
	EXPECT_FALSE(upatch_name_signed(&u));
	u.signed_name = signed_name;
	EXPECT_TRUE(upatch_name_signed(&u));
	u.hdr.name[2] = 'y';
	EXPECT_FALSE(upatch_name_signed(&u));
}

#define PAYLOAD "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

static void member_is_a_name_and_a_payload(void)
{
	EXPECT_TRUE(upatch_member_valid("fix", PAYLOAD));
	EXPECT_FALSE(upatch_member_valid("a\nb", PAYLOAD));
	EXPECT_FALSE(upatch_member_valid("../fix", PAYLOAD));
	EXPECT_FALSE(upatch_member_valid("", PAYLOAD));
	EXPECT_FALSE(upatch_member_valid("fix", PAYLOAD "0"));
	EXPECT_FALSE(upatch_member_valid("fix", "00"));
	EXPECT_FALSE(upatch_member_valid("fix", NULL));
}

/* A name's pin directory spells each dot in two bytes, within NAME_MAX. */
static void name_fits_its_pin_directory(void)
{
	char name[NAME_MAX + 2];

	memset(name, 'a', NAME_MAX);
	name[NAME_MAX] = '\0';
	EXPECT_TRUE(upatch_name_valid(name));
	name[NAME_MAX - 1] = '.';
	EXPECT_FALSE(upatch_name_valid(name));
	name[NAME_MAX - 1] = '\0';
	name[NAME_MAX - 2] = '.';
	EXPECT_TRUE(upatch_name_valid(name));
	memset(name, 'a', NAME_MAX + 1);
	name[NAME_MAX + 1] = '\0';
	EXPECT_FALSE(upatch_name_valid(name));
}

static void an_xdp_program_names_no_site(void)
{
	struct upatch_prog_entry prog = {};
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];
	__u32 field;

	EXPECT_UEQ(sizeof(prog), 160);
	one_raw_tracepoint(buf, 0);
	prog.kind = cpu_to_le32(UPATCH_ATTACH_XDP);
	memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
	ASSERT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), 0);
	EXPECT_UEQ(specs[0].kind, UPATCH_ATTACH_XDP);
	EXPECT_UEQ(specs[0].offset, 0);
	EXPECT_STREQ(specs[0].target, "");
	prog_specs_free(specs, 1);
	specs = NULL;
	for (field = 0; field < 6; field++) {
		memset(&prog, 0, sizeof(prog));
		prog.kind = cpu_to_le32(UPATCH_ATTACH_XDP);
		/* The low half once held the device classes of the program. */
		if (field == 0)
			prog.offset = cpu_to_le64(2);
		else if (field == 1)
			prog.offset = cpu_to_le64(1ULL << 32);
		else if (field == 2)
			prog.target[0] = 'x';
		else if (field == 3)
			prog.map[0] = 'x';
		else if (field == 4)
			prog.target[sizeof(prog.target) - 1] = 'x';
		else
			prog.map[sizeof(prog.map) - 1] = 'x';
		memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
		EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
		EXPECT_FALSE(specs);
	}
}

static void a_tcx_program_names_a_direction_and_no_site(void)
{
	static const __u32 kinds[] = {
		UPATCH_ATTACH_TCX_INGRESS, UPATCH_ATTACH_TCX_EGRESS,
	};
	struct upatch_prog_entry prog = {};
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];
	__u32 field, i;

	one_raw_tracepoint(buf, 0);
	for (i = 0; i < ARRAY_SIZE(kinds); i++) {
		memset(&prog, 0, sizeof(prog));
		prog.kind = cpu_to_le32(kinds[i]);
		memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
		ASSERT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), 0);
		EXPECT_UEQ(specs[0].kind, kinds[i]);
		EXPECT_UEQ(specs[0].offset, 0);
		EXPECT_STREQ(specs[0].target, "");
		prog_specs_free(specs, 1);
		specs = NULL;
		for (field = 0; field < 3; field++) {
			memset(&prog, 0, sizeof(prog));
			prog.kind = cpu_to_le32(kinds[i]);
			if (field == 0)
				prog.offset = cpu_to_le64(1);
			else if (field == 1)
				prog.target[0] = 'x';
			else
				prog.map[0] = 'x';
			memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
			EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
			EXPECT_FALSE(specs);
		}
	}
}

/* Its plan names the files, so the signed metadata holds the kind alone. */
static void a_uprobe_program_a_plan_places_names_no_binary(void)
{
	static const __u32 kinds[] = {
		UPATCH_ATTACH_UPROBE_PLAN, UPATCH_ATTACH_URETPROBE_PLAN,
	};
	struct upatch_prog_entry prog = {};
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];
	__u32 field, i;

	one_raw_tracepoint(buf, 0);
	for (i = 0; i < ARRAY_SIZE(kinds); i++) {
		memset(&prog, 0, sizeof(prog));
		prog.kind = cpu_to_le32(kinds[i]);
		memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
		ASSERT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), 0);
		EXPECT_UEQ(specs[0].kind, kinds[i]);
		EXPECT_TRUE(kind_is_uprobe_plan(specs[0].kind) &&
			    kind_is_planned(specs[0].kind) &&
			    !kind_is_device(specs[0].kind) &&
			    !kind_has_uprobe_target(specs[0].kind));
		EXPECT_UEQ(specs[0].nr_uprobe_offsets, 0);
		EXPECT_STREQ(specs[0].target, "");
		prog_specs_free(specs, 1);
		specs = NULL;
		for (field = 0; field < 3; field++) {
			memset(&prog, 0, sizeof(prog));
			prog.kind = cpu_to_le32(kinds[i]);
			if (field == 0)
				prog.offset = cpu_to_le64(1);
			else if (field == 1)
				prog.target[0] = '/';
			else
				prog.map[0] = 'x';
			memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
			EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
			EXPECT_FALSE(specs);
		}
	}
	memset(&prog, 0, sizeof(prog));
	prog.kind = cpu_to_le32(UPATCH_ATTACH_URETPROBE_PLAN + 1);
	memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
	EXPECT_FALSE(specs);
}

static void two_xdp_programs_share_a_upatch(void)
{
	__u8 buf[sizeof(struct upatch_prog_metadata) +
		 2 * sizeof(struct upatch_prog_entry)];
	struct upatch_prog_metadata md = {};
	struct upatch_prog_entry prog = {};
	struct prog_spec *specs = NULL;

	md.magic = cpu_to_le32(UPATCH_PROG_MAGIC);
	md.version = cpu_to_le32(UPATCH_PROG_VERSION);
	md.nr_progs = cpu_to_le32(2);
	memcpy(buf, &md, sizeof(md));
	prog.role = cpu_to_le32(UPATCH_PROG_ROLE_ATTACH);
	prog.kind = cpu_to_le32(UPATCH_ATTACH_XDP);
	memcpy(buf + sizeof(md), &prog, sizeof(prog));
	memcpy(buf + sizeof(md) + sizeof(prog), &prog, sizeof(prog));
	ASSERT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 2, &specs), 0);
	EXPECT_UEQ(specs[0].kind, UPATCH_ATTACH_XDP);
	EXPECT_UEQ(specs[1].kind, UPATCH_ATTACH_XDP);
	prog_specs_free(specs, 2);
}

struct java_fixture {
	struct upatch_header header;
	__u8 signature[8];
	__u8 jar[8];
	char name[UPATCH_NAME_MAX];
	__le32 type;
	__u8 pad[4];
	struct upatch_signed_section dir[3];
	struct upatch_signed_trailer trailer;
};

#define JAVA_DATA_OFF	offsetof(struct java_fixture, jar)

static void java_section(struct java_fixture *f, __u32 i, __u32 tag,
			 size_t off, __u32 len)
{
	f->dir[i].tag = cpu_to_le32(tag);
	f->dir[i].off = cpu_to_le32(off - JAVA_DATA_OFF);
	f->dir[i].len = cpu_to_le32(len);
}

static void java_load(struct java_fixture *f, __u32 signed_type)
{
	memset(f, 0, sizeof(*f));
	f->header.magic = cpu_to_le64(UPATCH_MAGIC);
	f->header.version = cpu_to_le32(UPATCH_VERSION);
	f->header.type = cpu_to_le32(UPATCH_TYPE_JAVA);
	memcpy(f->header.name, "agent", sizeof("agent"));
	f->header.signature_off =
		cpu_to_le32(offsetof(struct java_fixture, signature));
	f->header.signature_len = cpu_to_le32(sizeof(f->signature));
	f->header.data_off = cpu_to_le32(JAVA_DATA_OFF);
	f->header.data_len = cpu_to_le32(sizeof(*f) - JAVA_DATA_OFF);
	memcpy(f->jar, "PK\x03\x04jar", sizeof(f->jar));
	memcpy(f->name, "agent", sizeof("agent"));
	f->type = cpu_to_le32(signed_type);
	java_section(f, 0, UPATCH_SECTION_NAME,
		     offsetof(struct java_fixture, name), sizeof(f->name));
	java_section(f, 1, UPATCH_SECTION_JAR,
		     offsetof(struct java_fixture, jar), sizeof(f->jar));
	java_section(f, 2, UPATCH_SECTION_TYPE,
		     offsetof(struct java_fixture, type), sizeof(f->type));
	f->trailer.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC);
	f->trailer.version = cpu_to_le32(UPATCH_SIGNED_VERSION);
	f->trailer.dir_off =
		cpu_to_le32(offsetof(struct java_fixture, dir) - JAVA_DATA_OFF);
	f->trailer.nr_sections = cpu_to_le32(3);
}

static void java_load_opens_with_its_jar(void)
{
	struct java_fixture f;
	struct upatch u;
	const void *jar;
	__u32 len;

	java_load(&f, UPATCH_TYPE_JAVA);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_STREQ(upatch_type_str(&u), "java");
	EXPECT_UEQ(upatch_signed_type(&u), UPATCH_TYPE_JAVA);
	EXPECT_TRUE(upatch_name_signed(&u));
	jar = upatch_signed_jar(&u, &len);
	EXPECT_UEQ(len, sizeof(f.jar));
	EXPECT_TRUE(jar && !memcmp(jar, f.jar, sizeof(f.jar)));
	upatch_close(&u);
}

static void java_header_needs_the_signed_type(void)
{
	struct java_fixture f;
	struct upatch u;

	java_load(&f, UPATCH_TYPE_SIGNED_BPF);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.trailer.nr_sections = cpu_to_le32(2);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.type = cpu_to_le32(4);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.type = cpu_to_le32(UPATCH_TYPE_PLAIN_BPF);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -ENOEXEC);
}

static void java_header_carries_no_loader(void)
{
	struct java_fixture f;
	struct upatch u;

	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.loader_insns_off = f.header.signature_off;
	f.header.loader_insns_len = cpu_to_le32(8);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.nr_progs = cpu_to_le32(1);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.signature_len = 0;
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
}

/*
 * A BPF upatch whose signed bytes, the loader and then the data, hold a
 * second directory where a split 16 bytes earlier looks for one.
 */
struct split_fixture {
	struct upatch_header header;
	__u8 signature[8];
	__u8 insns[32];
	char name[UPATCH_NAME_MAX];
	struct upatch_signed_section other_dir;
	struct upatch_signed_section dir;
	struct upatch_signed_trailer trailer;
};

#define SPLIT_DATA_OFF	offsetof(struct split_fixture, name)

/* The header gives the last shift bytes of the loader to the data. */
static void split_load(struct split_fixture *f, __u32 shift)
{
	memset(f, 0, sizeof(*f));
	f->header.magic = cpu_to_le64(UPATCH_MAGIC);
	f->header.version = cpu_to_le32(UPATCH_VERSION);
	f->header.type = cpu_to_le32(UPATCH_TYPE_SIGNED_BPF);
	memcpy(f->header.name, "fix", sizeof("fix"));
	f->header.signature_off =
		cpu_to_le32(offsetof(struct split_fixture, signature));
	f->header.signature_len = cpu_to_le32(sizeof(f->signature));
	f->header.loader_insns_off =
		cpu_to_le32(offsetof(struct split_fixture, insns));
	f->header.loader_insns_len = cpu_to_le32(sizeof(f->insns) - shift);
	f->header.data_off = cpu_to_le32(SPLIT_DATA_OFF - shift);
	f->header.data_len = cpu_to_le32(sizeof(*f) - SPLIT_DATA_OFF + shift);
	memset(f->insns, 'x', sizeof(f->insns));
	memcpy(f->name, "fix", sizeof("fix"));
	f->other_dir.tag = cpu_to_le32(UPATCH_SECTION_NAME);
	f->other_dir.len = cpu_to_le32(sizeof(f->name));
	f->dir = f->other_dir;
	f->trailer.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC);
	f->trailer.version = cpu_to_le32(UPATCH_SIGNED_VERSION);
	f->trailer.dir_off =
		cpu_to_le32(offsetof(struct split_fixture, dir) - SPLIT_DATA_OFF);
	f->trailer.nr_sections = cpu_to_le32(1);
}

static void one_signature_keeps_its_sections_in_one_split(void)
{
	struct split_fixture f;
	struct upatch u;

	split_load(&f, 0);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_TRUE(upatch_name_signed(&u));
	upatch_close(&u);
	split_load(&f, 16);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_TRUE(!upatch_signed_name(&u));
	upatch_close(&u);
}

/* A BPF upatch whose signed data is its name and an attach script. */
/* A section the reader refuses takes every signed section with it. */
static bool script_refused(const void *file, size_t size)
{
	struct upatch_attach_program_view prog;
	struct upatch_attach_order_view order;
	struct upatch_attach_source_view src;
	struct upatch_attach_script_view view;
	struct upatch u;
	bool refused;

	if (upatch_open_memory(file, size, &u))
		return false;
	refused = !upatch_has_attach_script(&u) && !upatch_signed_name(&u) &&
		  upatch_attach_script_view(&u, &view) == -ENOENT &&
		  upatch_attach_source_view(&u, 0, &src) == -ENOENT &&
		  upatch_attach_program_view(&u, 0, &prog) == -ENOENT &&
		  upatch_attach_order_view(&u, 0, &order) == -ENOENT;
	upatch_close(&u);
	return refused;
}

static bool attach_refused(const struct attach_fixture *f)
{
	return script_refused(f, sizeof(*f));
}

static void attach_script_opens_with_its_sources_in_order(void)
{
	struct upatch_attach_program_view prog;
	struct upatch_attach_source_view src;
	struct upatch_attach_script_view view;
	struct upatch_attach_script script;
	struct attach_fixture f;
	struct upatch u;

	attach_load(&f, &script);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	ASSERT_TRUE(upatch_has_attach_script(&u));
	EXPECT_TRUE(upatch_name_signed(&u));
	ASSERT_EQ(upatch_attach_script_view(&u, &view), 0);
	EXPECT_UEQ(view.language, UPATCH_ATTACH_LANG_LUA);
	EXPECT_UEQ(view.api_version, 1);
	EXPECT_UEQ(view.nr_sources, 2);
	EXPECT_STREQ(view.entrypoint, "attach");
	EXPECT_STREQ(view.export, "");
	ASSERT_EQ(upatch_attach_source_view(&u, 0, &src), 0);
	EXPECT_STREQ(src.name, "lib/net.lua");
	EXPECT_UEQ(src.source_len, sizeof(f.first));
	EXPECT_MEMEQ(src.source, f.first, sizeof(f.first));
	ASSERT_EQ(upatch_attach_source_view(&u, 1, &src), 0);
	EXPECT_STREQ(src.name, "attach.lua");
	EXPECT_UEQ(src.source_len, sizeof(f.second));
	EXPECT_MEMEQ(src.source, f.second, sizeof(f.second));
	EXPECT_EQ(upatch_attach_source_view(&u, 2, &src), -ENOENT);
	EXPECT_EQ(upatch_attach_source_view(&u, UINT32_MAX, &src), -ENOENT);
	EXPECT_UEQ(view.nr_programs, 2);
	ASSERT_EQ(upatch_attach_program_view(&u, 0, &prog), 0);
	EXPECT_STREQ(prog.name, "fw_xdp");
	EXPECT_UEQ(prog.section_len, sizeof(f.xdp_section));
	EXPECT_MEMEQ(prog.section, "xdp.frags", sizeof(f.xdp_section));
	ASSERT_EQ(upatch_attach_program_view(&u, 1, &prog), 0);
	EXPECT_STREQ(prog.name, "see_open");
	EXPECT_UEQ(prog.section_len, sizeof(f.fentry_section));
	EXPECT_MEMEQ(prog.section, "fentry/vfs_open", sizeof(f.fentry_section));
	EXPECT_EQ(upatch_attach_program_view(&u, 2, &prog), -ENOENT);
	EXPECT_EQ(upatch_attach_program_view(&u, UINT32_MAX, &prog), -ENOENT);
	upatch_close(&u);
}

static void a_upatch_without_a_script_has_none(void)
{
	struct upatch_attach_program_view prog;
	struct upatch_attach_source_view src;
	struct upatch_attach_script_view view;
	struct split_fixture f;
	struct upatch u;

	split_load(&f, 0);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_TRUE(upatch_name_signed(&u));
	EXPECT_FALSE(upatch_has_attach_script(&u));
	EXPECT_EQ(upatch_attach_script_view(&u, &view), -ENOENT);
	EXPECT_EQ(upatch_attach_source_view(&u, 0, &src), -ENOENT);
	EXPECT_EQ(upatch_attach_program_view(&u, 0, &prog), -ENOENT);
	upatch_close(&u);
}

static void attach_script_header_is_checked(void)
{
	struct upatch_attach_script script;
	struct attach_fixture f;

	attach_load(&f, &script);
	EXPECT_FALSE(attach_refused(&f));

	script.magic = cpu_to_le32(UPATCH_DECODER_MAGIC);
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	script.version = cpu_to_le32(UPATCH_ATTACH_SCRIPT_VERSION + 1);
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	script.language = 0;
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	script.api_version = 0;
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));
}

static void an_attach_script_names_the_function_it_exports_with(void)
{
	struct upatch_attach_script_view view;
	struct upatch_attach_script script;
	struct attach_fixture f;
	struct upatch u;

	attach_load(&f, &script);
	strscpy_literal(script.export, "export");
	attach_header(&f, &script);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	ASSERT_EQ(upatch_attach_script_view(&u, &view), 0);
	EXPECT_STREQ(view.entrypoint, "attach");
	EXPECT_STREQ(view.export, "export");
	upatch_close(&u);
}

static void attach_script_strings_are_set_and_terminated(void)
{
	struct upatch_attach_script script;
	struct attach_fixture f;

	attach_load(&f, &script);
	script.entrypoint[0] = '\0';
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	memset(script.entrypoint, 'e', sizeof(script.entrypoint));
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	memset(script.export, 'e', sizeof(script.export));
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.sources[1].name[0] = '\0';
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	memset(f.sources[0].name, 'n', sizeof(f.sources[0].name));
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.programs[1].name[0] = '\0';
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	memset(f.programs[0].name, 'p', sizeof(f.programs[0].name));
	EXPECT_TRUE(attach_refused(&f));
}

static void attach_script_counts_its_sources(void)
{
	struct upatch_attach_script script;
	struct attach_fixture f;

	attach_load(&f, &script);
	script.nr_sources = 0;
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	script.nr_sources = cpu_to_le32(UPATCH_ATTACH_SOURCES_MAX + 1);
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));

	/* One entry, whose source the second entry's bytes would start. */
	attach_load(&f, &script);
	script.nr_sources = cpu_to_le32(1);
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));

	/* The same for the programs, and one more than the entries there are. */
	attach_load(&f, &script);
	script.nr_programs = cpu_to_le32(1);
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	script.nr_programs = cpu_to_le32(3);
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	script.nr_programs = cpu_to_le32(UINT32_MAX);
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	script.nr_sources = cpu_to_le32(UINT32_MAX);
	attach_header(&f, &script);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.dir[2].len = cpu_to_le32(sizeof(f.script) + sizeof(f.sources[0]));
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.dir[2].len = cpu_to_le32(sizeof(f.script) - 1);
	EXPECT_TRUE(attach_refused(&f));
}

static void attach_script_sources_tile_the_section(void)
{
	struct upatch_attach_script script;
	struct attach_fixture f;

	attach_load(&f, &script);
	f.sources[1].off = cpu_to_le32(le32_to_cpu(f.sources[1].off) + 1);
	f.sources[1].len = cpu_to_le32(sizeof(f.second) - 1);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.sources[1].off = cpu_to_le32(le32_to_cpu(f.sources[1].off) - 1);
	f.sources[1].len = cpu_to_le32(sizeof(f.second) + 1);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.sources[0].off = cpu_to_le32(sizeof(f.script));
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.sources[0].len = 0;
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.sources[1].len = cpu_to_le32(sizeof(f.second) - 1);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.sources[1].len = cpu_to_le32(sizeof(f.second) + 1);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.sources[1].len = cpu_to_le32(UINT32_MAX);
	EXPECT_TRUE(attach_refused(&f));
}

/* A script of a upatch without a program names none, and ends at its sources. */
struct attach_fixture_bare {
	struct upatch_header header;
	__u8 signature[8];
	__u8 insns[32];
	char name[UPATCH_NAME_MAX];
	__u8 script[sizeof(struct upatch_attach_script)];
	struct upatch_attach_source source;
	char text[8];
	struct upatch_signed_section dir[2];
	struct upatch_signed_trailer trailer;
};

BUILD_BUG_ON(sizeof(struct attach_fixture_bare) !=
	     offsetofend(struct attach_fixture_bare, trailer));

static void attach_script_names_no_program_of_a_upatch_without_one(void)
{
	const size_t data = offsetof(struct attach_fixture_bare, name);
	const size_t at = offsetof(struct attach_fixture_bare, script);
	struct upatch_attach_program_view prog;
	struct upatch_attach_script_view view;
	struct upatch_attach_script script = {
		.magic = cpu_to_le32(UPATCH_ATTACH_SCRIPT_MAGIC),
		.version = cpu_to_le32(UPATCH_ATTACH_SCRIPT_VERSION),
		.language = cpu_to_le32(UPATCH_ATTACH_LANG_LUA),
		.api_version = cpu_to_le32(1),
		.nr_sources = cpu_to_le32(1),
		.entrypoint = "attach",
	};
	struct attach_fixture_bare f = {};
	struct upatch u;

	f.header.magic = cpu_to_le64(UPATCH_MAGIC);
	f.header.version = cpu_to_le32(UPATCH_VERSION);
	f.header.type = cpu_to_le32(UPATCH_TYPE_SIGNED_BPF);
	memcpy(f.header.name, "fix", sizeof("fix"));
	f.header.signature_off =
		cpu_to_le32(offsetof(struct attach_fixture_bare, signature));
	f.header.signature_len = cpu_to_le32(sizeof(f.signature));
	f.header.loader_insns_off =
		cpu_to_le32(offsetof(struct attach_fixture_bare, insns));
	f.header.loader_insns_len = cpu_to_le32(sizeof(f.insns));
	f.header.data_off = cpu_to_le32(data);
	f.header.data_len = cpu_to_le32(sizeof(f) - data);
	memcpy(f.name, "fix", sizeof("fix"));
	memcpy(f.script, &script, sizeof(f.script));
	strscpy_literal(f.source.name, "attach.lua");
	f.source.off = cpu_to_le32(offsetof(struct attach_fixture_bare, text) - at);
	f.source.len = cpu_to_le32(sizeof(f.text));
	memset(f.text, 't', sizeof(f.text));
	f.dir[0].tag = cpu_to_le32(UPATCH_SECTION_NAME);
	f.dir[0].len = cpu_to_le32(sizeof(f.name));
	f.dir[1].tag = cpu_to_le32(UPATCH_SECTION_ATTACH_SCRIPT);
	f.dir[1].off = cpu_to_le32(at - data);
	f.dir[1].len = cpu_to_le32(offsetof(struct attach_fixture_bare, dir) - at);
	f.trailer.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC);
	f.trailer.version = cpu_to_le32(UPATCH_SIGNED_VERSION);
	f.trailer.dir_off = cpu_to_le32(offsetof(struct attach_fixture_bare, dir) -
					data);
	f.trailer.nr_sections = cpu_to_le32(2);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	ASSERT_EQ(upatch_attach_script_view(&u, &view), 0);
	EXPECT_UEQ(view.nr_sources, 1);
	EXPECT_UEQ(view.nr_programs, 0);
	EXPECT_EQ(upatch_attach_program_view(&u, 0, &prog), -ENOENT);
	upatch_close(&u);
}

static void attach_script_section_names_tile_the_rest(void)
{
	struct upatch_attach_script script;
	struct attach_fixture f;

	attach_load(&f, &script);
	f.programs[0].off = cpu_to_le32(le32_to_cpu(f.programs[0].off) + 1);
	f.programs[0].len = cpu_to_le32(sizeof(f.xdp_section) - 1);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.programs[0].off = f.sources[1].off;
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.programs[1].len = 0;
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.programs[1].len = cpu_to_le32(sizeof(f.fentry_section) - 1);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.programs[1].len = cpu_to_le32(sizeof(f.fentry_section) + 1);
	EXPECT_TRUE(attach_refused(&f));

	attach_load(&f, &script);
	f.programs[1].len = cpu_to_le32(UINT32_MAX);
	EXPECT_TRUE(attach_refused(&f));

	/* The section names behind the sources, not among them. */
	attach_load(&f, &script);
	f.sources[1].len = cpu_to_le32(sizeof(f.second) + sizeof(f.xdp_section));
	EXPECT_TRUE(attach_refused(&f));
}

static bool order_refused(const struct order_fixture *f)
{
	return script_refused(f, sizeof(*f));
}

static const struct prog_spec order_specs[] = {
	{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_TCX_INGRESS },
	{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_RAW_TRACEPOINT },
};

static void attach_orders_read_back_by_program_and_name(void)
{
	struct upatch_attach_script_view view;
	struct upatch_attach_order_view order;
	struct order_fixture f;
	struct upatch u;

	order_load(&f);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	ASSERT_EQ(upatch_attach_script_view(&u, &view), 0);
	EXPECT_UEQ(view.nr_orders, 2);
	ASSERT_EQ(upatch_attach_order_view(&u, 0, &order), 0);
	EXPECT_UEQ(order.program, 0);
	EXPECT_FALSE(order.before);
	EXPECT_STREQ(order.upatch, "decap-a");
	ASSERT_EQ(upatch_attach_order_view(&u, 1, &order), 0);
	EXPECT_UEQ(order.program, 0);
	EXPECT_TRUE(order.before);
	EXPECT_STREQ(order.upatch, "zeta-fw");
	EXPECT_EQ(upatch_attach_order_view(&u, 2, &order), -ENOENT);
	EXPECT_TRUE(!order.upatch);
	EXPECT_EQ(upatch_attach_order_view(&u, UINT32_MAX, &order), -ENOENT);
	EXPECT_TRUE(upatch_attach_orders_fit(&u, order_specs,
					     ARRAY_SIZE(order_specs)));
	upatch_close(&u);
}

static void an_attach_script_may_have_no_order(void)
{
	struct upatch_attach_script_view view;
	struct upatch_attach_order_view order;
	struct upatch_attach_script script;
	struct attach_fixture f;
	struct upatch u;

	attach_load(&f, &script);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	ASSERT_EQ(upatch_attach_script_view(&u, &view), 0);
	EXPECT_UEQ(view.nr_orders, 0);
	EXPECT_EQ(upatch_attach_order_view(&u, 0, &order), -ENOENT);
	EXPECT_TRUE(upatch_attach_orders_fit(&u, order_specs,
					     ARRAY_SIZE(order_specs)));
	upatch_close(&u);
}

static void an_attach_order_is_of_a_tcx_program_against_another_upatch(void)
{
	struct prog_spec specs[ARRAY_SIZE(order_specs)];
	struct order_fixture f;
	struct upatch u;

	order_load(&f);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	memcpy(specs, order_specs, sizeof(specs));
	specs[0].kind = UPATCH_ATTACH_TCX_EGRESS;
	EXPECT_TRUE(upatch_attach_orders_fit(&u, specs, ARRAY_SIZE(specs)));
	specs[0].kind = UPATCH_ATTACH_XDP;
	EXPECT_FALSE(upatch_attach_orders_fit(&u, specs, ARRAY_SIZE(specs)));
	specs[0] = order_specs[0];
	specs[0].role = UPATCH_PROG_ROLE_SERIALIZER;
	EXPECT_FALSE(upatch_attach_orders_fit(&u, specs, ARRAY_SIZE(specs)));
	upatch_close(&u);

	order_load(&f);
	memcpy(f.header.name, "zeta-fw", sizeof("zeta-fw"));
	memcpy(f.name, "zeta-fw", sizeof("zeta-fw"));
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_FALSE(upatch_attach_orders_fit(&u, order_specs,
					      ARRAY_SIZE(order_specs)));
	upatch_close(&u);
}

static void an_attach_order_names_a_program_a_relation_and_a_upatch(void)
{
	struct order_fixture f;

	order_load(&f);
	f.orders[1].program = cpu_to_le32(2);
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	f.orders[0].relation = 0;
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	f.orders[1].relation = cpu_to_le32(UPATCH_ATTACH_ORDER_AFTER + 1);
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	f.first[sizeof(f.first) - 1] = 'x';
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	f.first[2] = '/';
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	f.first[0] = '.';
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	f.first[2] = '\0';
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	f.first[0] = '\0';
	EXPECT_TRUE(order_refused(&f));
}

static void attach_orders_ascend_by_program_and_name(void)
{
	struct upatch_attach_order_view order;
	struct order_fixture f;
	struct upatch u;

	/* Once for a program, whichever way the two orders point. */
	order_load(&f);
	memcpy(f.second, f.first, sizeof(f.second));
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	strscpy_literal(f.first, "zeta-fw");
	strscpy_literal(f.second, "decap-a");
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	f.orders[0].program = cpu_to_le32(1);
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	strscpy_literal(f.first, "zeta-fw");
	strscpy_literal(f.second, "decap-a");
	f.orders[1].program = cpu_to_le32(1);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	ASSERT_EQ(upatch_attach_order_view(&u, 1, &order), 0);
	EXPECT_UEQ(order.program, 1);
	EXPECT_STREQ(order.upatch, "decap-a");
	EXPECT_FALSE(upatch_attach_orders_fit(&u, order_specs,
					      ARRAY_SIZE(order_specs)));
	upatch_close(&u);
}

static void an_attach_order_of_a_program_past_the_specs_is_refused(void)
{
	static const struct prog_spec tcx[] = {
		{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_TCX_INGRESS },
		{ .role = UPATCH_PROG_ROLE_ATTACH, .kind = UPATCH_ATTACH_TCX_EGRESS },
	};
	struct order_fixture f;
	struct upatch u;

	order_load(&f);
	strscpy_literal(f.first, "zeta-fw");
	strscpy_literal(f.second, "decap-a");
	f.orders[1].program = cpu_to_le32(1);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_TRUE(upatch_attach_orders_fit(&u, tcx, ARRAY_SIZE(tcx)));
	EXPECT_FALSE(upatch_attach_orders_fit(&u, tcx, 1));
	EXPECT_FALSE(upatch_attach_orders_fit(&u, NULL, 0));
	upatch_close(&u);
}

static void attach_order_names_tile_the_rest(void)
{
	struct order_fixture f;

	order_load(&f);
	f.orders[0].off = cpu_to_le32(le32_to_cpu(f.orders[0].off) + 1);
	f.orders[0].len = cpu_to_le32(sizeof(f.first) - 1);
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	f.orders[0].off = f.programs[1].off;
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	f.orders[1].len = cpu_to_le32(sizeof(f.second) + 1);
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	f.orders[1].len = cpu_to_le32(UINT32_MAX);
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	f.orders[1].len = 0;
	EXPECT_TRUE(order_refused(&f));

	/* The upatch names behind the section names, not among them. */
	order_load(&f);
	f.programs[1].len = cpu_to_le32(sizeof(f.fentry_section) +
					sizeof(f.first));
	EXPECT_TRUE(order_refused(&f));
}

static void attach_order_count_is_checked(void)
{
	struct order_fixture f;

	order_load(&f);
	order_header(&f, 1, 0);
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	order_header(&f, 3, 0);
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	order_header(&f, UPATCH_ATTACH_ORDERS_MAX + 1, 0);
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	order_header(&f, UINT32_MAX, 0);
	EXPECT_TRUE(order_refused(&f));

	order_load(&f);
	order_header(&f, 2, 1);
	EXPECT_TRUE(order_refused(&f));
}

static void attach_script_appears_once(void)
{
	struct upatch_attach_script script;
	struct attach_fixture f;

	attach_load(&f, &script);
	f.dir[0] = f.dir[2];
	f.trailer.dir_off = cpu_to_le32(offsetof(struct attach_fixture, dir) -
					ATTACH_DATA_OFF);
	f.trailer.nr_sections = cpu_to_le32(3);
	EXPECT_TRUE(attach_refused(&f));
}

static const struct unit_case cases[] = {
	UNIT_CASE(prog_specs_take_the_signed_counts),
	UNIT_CASE(prog_specs_refuse_another_header_count),
	UNIT_CASE(kprobe_multi_names_are_parsed_in_order),
	UNIT_CASE(kprobe_multi_refuses_a_malformed_list),
	UNIT_CASE(kprobe_multi_block_is_exact),
	UNIT_CASE(usdt_specs_and_sites_are_parsed),
	UNIT_CASE(usdt_block_is_exact),
	UNIT_CASE(usdt_block_refuses_what_it_does_not_know),
	UNIT_CASE(usdt_scaled_index_is_x86_alone),
	UNIT_CASE(usdt_block_belongs_to_usdt_programs),
	UNIT_CASE(policy_path_takes_a_wildcard_in_its_last_component),
	UNIT_CASE(policy_path_ends_within_its_buffer_and_its_limit),
	UNIT_CASE(policy_path_pattern_is_the_last_component_with_a_wildcard),
	UNIT_CASE(kprobe_sym_is_one_plain_name),
	UNIT_CASE(header_name_is_terminated),
	UNIT_CASE(prog_name_is_what_the_kernel_takes),
	UNIT_CASE(name_signed_is_the_header_name),
	UNIT_CASE(member_is_a_name_and_a_payload),
	UNIT_CASE(name_fits_its_pin_directory),
	UNIT_CASE(an_xdp_program_names_no_site),
	UNIT_CASE(a_tcx_program_names_a_direction_and_no_site),
	UNIT_CASE(a_uprobe_program_a_plan_places_names_no_binary),
	UNIT_CASE(two_xdp_programs_share_a_upatch),
	UNIT_CASE(java_load_opens_with_its_jar),
	UNIT_CASE(java_header_needs_the_signed_type),
	UNIT_CASE(java_header_carries_no_loader),
	UNIT_CASE(one_signature_keeps_its_sections_in_one_split),
	UNIT_CASE(attach_script_opens_with_its_sources_in_order),
	UNIT_CASE(a_upatch_without_a_script_has_none),
	UNIT_CASE(attach_script_header_is_checked),
	UNIT_CASE(an_attach_script_names_the_function_it_exports_with),
	UNIT_CASE(attach_script_strings_are_set_and_terminated),
	UNIT_CASE(attach_script_counts_its_sources),
	UNIT_CASE(attach_script_sources_tile_the_section),
	UNIT_CASE(attach_script_section_names_tile_the_rest),
	UNIT_CASE(attach_script_names_no_program_of_a_upatch_without_one),
	UNIT_CASE(attach_orders_read_back_by_program_and_name),
	UNIT_CASE(an_attach_script_may_have_no_order),
	UNIT_CASE(an_attach_order_is_of_a_tcx_program_against_another_upatch),
	UNIT_CASE(an_attach_order_names_a_program_a_relation_and_a_upatch),
	UNIT_CASE(attach_orders_ascend_by_program_and_name),
	UNIT_CASE(an_attach_order_of_a_program_past_the_specs_is_refused),
	UNIT_CASE(attach_order_names_tile_the_rest),
	UNIT_CASE(attach_order_count_is_checked),
	UNIT_CASE(attach_script_appears_once),
	{}
};

UNIT_SUITE(upatch, cases);

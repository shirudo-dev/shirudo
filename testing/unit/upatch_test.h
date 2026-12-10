/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TEST_UPATCH_H
#define SHIRUDO_TEST_UPATCH_H

#include <stddef.h>
#include <string.h>

#include <shirudo/byteorder.h>
#include <shirudo/compiler.h>
#include <shirudo/misc.h>
#include <shirudo/string.h>
#include <shirudo/upatch.h>

/*
 * A load whose signed sections are its name and an attach script of two
 * sources and two programs, an XDP one and an fentry one.
 */
struct attach_fixture {
	struct upatch_header header;
	__u8 signature[8];
	__u8 insns[32];
	char name[UPATCH_NAME_MAX];
	__u8 script[sizeof(struct upatch_attach_script)];
	struct upatch_attach_source sources[2];
	struct upatch_attach_program programs[2];
	char first[8];
	char second[16];
	char xdp_section[9];
	char fentry_section[15];
	struct upatch_signed_section dir[3];
	struct upatch_signed_trailer trailer;
};

/* The trailer ends the data, so the fixture ends at its trailer. */
BUILD_BUG_ON(sizeof(struct attach_fixture) !=
	     offsetofend(struct attach_fixture, trailer));

#define ATTACH_DATA_OFF		offsetof(struct attach_fixture, name)
#define ATTACH_SCRIPT_OFF	offsetof(struct attach_fixture, script)
#define ATTACH_SCRIPT_LEN \
	(offsetof(struct attach_fixture, dir) - ATTACH_SCRIPT_OFF)

static inline void attach_header(struct attach_fixture *f,
				 const struct upatch_attach_script *script)
{
	memcpy(f->script, script, sizeof(f->script));
}

/* The directory is its last two entries; a case that wants three moves it. */
static inline void attach_load(struct attach_fixture *f,
			       struct upatch_attach_script *script)
{
	memset(f, 0, sizeof(*f));
	memset(script, 0, sizeof(*script));
	f->header.magic = cpu_to_le64(UPATCH_MAGIC);
	f->header.version = cpu_to_le32(UPATCH_VERSION);
	f->header.type = cpu_to_le32(UPATCH_TYPE_SIGNED_BPF);
	memcpy(f->header.name, "fix", sizeof("fix"));
	f->header.signature_off =
		cpu_to_le32(offsetof(struct attach_fixture, signature));
	f->header.signature_len = cpu_to_le32(sizeof(f->signature));
	f->header.loader_insns_off =
		cpu_to_le32(offsetof(struct attach_fixture, insns));
	f->header.loader_insns_len = cpu_to_le32(sizeof(f->insns));
	f->header.data_off = cpu_to_le32(ATTACH_DATA_OFF);
	f->header.data_len = cpu_to_le32(sizeof(*f) - ATTACH_DATA_OFF);
	memcpy(f->name, "fix", sizeof("fix"));
	script->magic = cpu_to_le32(UPATCH_ATTACH_SCRIPT_MAGIC);
	script->version = cpu_to_le32(UPATCH_ATTACH_SCRIPT_VERSION);
	script->language = cpu_to_le32(UPATCH_ATTACH_LANG_LUA);
	script->api_version = cpu_to_le32(1);
	script->nr_sources = cpu_to_le32(2);
	script->nr_programs = cpu_to_le32(2);
	strscpy_literal(script->entrypoint, "attach");
	attach_header(f, script);
	strscpy_literal(f->sources[0].name, "lib/net.lua");
	f->sources[0].off = cpu_to_le32(offsetof(struct attach_fixture, first) -
					ATTACH_SCRIPT_OFF);
	f->sources[0].len = cpu_to_le32(sizeof(f->first));
	strscpy_literal(f->sources[1].name, "attach.lua");
	f->sources[1].off = cpu_to_le32(offsetof(struct attach_fixture, second) -
					ATTACH_SCRIPT_OFF);
	f->sources[1].len = cpu_to_le32(sizeof(f->second));
	memset(f->first, '1', sizeof(f->first));
	memset(f->second, '2', sizeof(f->second));
	strscpy_literal(f->programs[0].name, "fw_xdp");
	f->programs[0].off =
		cpu_to_le32(offsetof(struct attach_fixture, xdp_section) -
			    ATTACH_SCRIPT_OFF);
	f->programs[0].len = cpu_to_le32(sizeof(f->xdp_section));
	strscpy_literal(f->programs[1].name, "see_open");
	f->programs[1].off =
		cpu_to_le32(offsetof(struct attach_fixture, fentry_section) -
			    ATTACH_SCRIPT_OFF);
	f->programs[1].len = cpu_to_le32(sizeof(f->fentry_section));
	memcpy(f->xdp_section, "xdp.frags", sizeof(f->xdp_section));
	memcpy(f->fentry_section, "fentry/vfs_open", sizeof(f->fentry_section));
	f->dir[1].tag = cpu_to_le32(UPATCH_SECTION_NAME);
	f->dir[1].len = cpu_to_le32(sizeof(f->name));
	f->dir[2].tag = cpu_to_le32(UPATCH_SECTION_ATTACH_SCRIPT);
	f->dir[2].off = cpu_to_le32(ATTACH_SCRIPT_OFF - ATTACH_DATA_OFF);
	f->dir[2].len = cpu_to_le32(ATTACH_SCRIPT_LEN);
	f->trailer.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC);
	f->trailer.version = cpu_to_le32(UPATCH_SIGNED_VERSION);
	f->trailer.dir_off = cpu_to_le32(offsetof(struct attach_fixture, dir[1]) -
					 ATTACH_DATA_OFF);
	f->trailer.nr_sections = cpu_to_le32(2);
}

/*
 * A load whose attach script has one source, a tcx program, an fentry
 * program and two orders of the tcx program.
 */
struct order_fixture {
	struct upatch_header header;
	__u8 signature[8];
	__u8 insns[32];
	char name[UPATCH_NAME_MAX];
	__u8 script[sizeof(struct upatch_attach_script)];
	struct upatch_attach_source source;
	struct upatch_attach_program programs[2];
	struct upatch_attach_order orders[2];
	char text[6];
	char tcx_section[11];
	char fentry_section[15];
	char first[8];
	char second[8];
	struct upatch_signed_section dir[2];
	struct upatch_signed_trailer trailer;
};

/* No padding ahead of the directory, which the names would not tile. */
BUILD_BUG_ON(offsetof(struct order_fixture, dir) !=
	     offsetofend(struct order_fixture, second));

#define ORDER_DATA_OFF		offsetof(struct order_fixture, name)
#define ORDER_SCRIPT_OFF	offsetof(struct order_fixture, script)
#define ORDER_AT(member) \
	cpu_to_le32(offsetof(struct order_fixture, member) - ORDER_SCRIPT_OFF)

static inline void order_header(struct order_fixture *f, __u32 nr_orders,
				__u32 reserved)
{
	struct upatch_attach_script script = {
		.magic = cpu_to_le32(UPATCH_ATTACH_SCRIPT_MAGIC),
		.version = cpu_to_le32(UPATCH_ATTACH_SCRIPT_VERSION),
		.language = cpu_to_le32(UPATCH_ATTACH_LANG_LUA),
		.api_version = cpu_to_le32(1),
		.nr_sources = cpu_to_le32(1),
		.nr_programs = cpu_to_le32(2),
		.nr_orders = cpu_to_le32(nr_orders),
		.reserved = cpu_to_le32(reserved),
		.entrypoint = "attach",
	};

	memcpy(f->script, &script, sizeof(f->script));
}

/* The tcx program runs after decap-a and before zeta-fw. */
static inline void order_load(struct order_fixture *f)
{
	memset(f, 0, sizeof(*f));
	f->header.magic = cpu_to_le64(UPATCH_MAGIC);
	f->header.version = cpu_to_le32(UPATCH_VERSION);
	f->header.type = cpu_to_le32(UPATCH_TYPE_SIGNED_BPF);
	memcpy(f->header.name, "fix", sizeof("fix"));
	f->header.signature_off =
		cpu_to_le32(offsetof(struct order_fixture, signature));
	f->header.signature_len = cpu_to_le32(sizeof(f->signature));
	f->header.loader_insns_off =
		cpu_to_le32(offsetof(struct order_fixture, insns));
	f->header.loader_insns_len = cpu_to_le32(sizeof(f->insns));
	f->header.data_off = cpu_to_le32(ORDER_DATA_OFF);
	f->header.data_len = cpu_to_le32(sizeof(*f) - ORDER_DATA_OFF);
	memcpy(f->name, "fix", sizeof("fix"));
	order_header(f, 2, 0);
	strscpy_literal(f->source.name, "attach.lua");
	f->source.off = ORDER_AT(text);
	f->source.len = cpu_to_le32(sizeof(f->text));
	memset(f->text, '1', sizeof(f->text));
	strscpy_literal(f->programs[0].name, "fw_tcx");
	f->programs[0].off = ORDER_AT(tcx_section);
	f->programs[0].len = cpu_to_le32(sizeof(f->tcx_section));
	memcpy(f->tcx_section, "tcx/ingress", sizeof(f->tcx_section));
	strscpy_literal(f->programs[1].name, "see_open");
	f->programs[1].off = ORDER_AT(fentry_section);
	f->programs[1].len = cpu_to_le32(sizeof(f->fentry_section));
	memcpy(f->fentry_section, "fentry/vfs_open", sizeof(f->fentry_section));
	f->orders[0].relation = cpu_to_le32(UPATCH_ATTACH_ORDER_AFTER);
	f->orders[0].off = ORDER_AT(first);
	f->orders[0].len = cpu_to_le32(sizeof(f->first));
	strscpy_literal(f->first, "decap-a");
	f->orders[1].relation = cpu_to_le32(UPATCH_ATTACH_ORDER_BEFORE);
	f->orders[1].off = ORDER_AT(second);
	f->orders[1].len = cpu_to_le32(sizeof(f->second));
	strscpy_literal(f->second, "zeta-fw");
	f->dir[0].tag = cpu_to_le32(UPATCH_SECTION_NAME);
	f->dir[0].len = cpu_to_le32(sizeof(f->name));
	f->dir[1].tag = cpu_to_le32(UPATCH_SECTION_ATTACH_SCRIPT);
	f->dir[1].off = cpu_to_le32(ORDER_SCRIPT_OFF - ORDER_DATA_OFF);
	f->dir[1].len = cpu_to_le32(offsetof(struct order_fixture, dir) -
				    ORDER_SCRIPT_OFF);
	f->trailer.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC);
	f->trailer.version = cpu_to_le32(UPATCH_SIGNED_VERSION);
	f->trailer.dir_off = cpu_to_le32(offsetof(struct order_fixture, dir) -
					 ORDER_DATA_OFF);
	f->trailer.nr_sections = cpu_to_le32(2);
}

#endif /* SHIRUDO_TEST_UPATCH_H */

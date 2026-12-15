/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TEST_CONFIG_UPATCH_H
#define SHIRUDO_TEST_CONFIG_UPATCH_H

#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>
#include <shirudo/upatch.h>

#include "io.h"
#include "unit.h"

static inline void config_binding(struct upatch_config_binding *b,
				  const char *base, const char *map)
{
	memset(b, 0, sizeof(*b));
	b->magic = cpu_to_le32(UPATCH_CONFIG_MAGIC);
	b->version = cpu_to_le32(UPATCH_CONFIG_VERSION);
	b->key = cpu_to_le32(7);
	memcpy(b->base, base, strlen(base) + 1);
	memcpy(b->map, map, min(strlen(map) + 1, sizeof(b->map)));
}

/* A config upatch: its name and its binding, one map and no program. */
struct config_fixture {
	struct upatch_header header;
	__u8 signature[8];
	__u8 insns[32];
	char name[UPATCH_NAME_MAX];
	struct upatch_config_binding binding;
	struct upatch_signed_section dir[2];
	struct upatch_signed_trailer trailer;
};

#define CONFIG_DATA_OFF	offsetof(struct config_fixture, name)

static inline void config_section(struct config_fixture *f, __u32 i,
				  __u32 tag, size_t off, __u32 len)
{
	f->dir[i].tag = cpu_to_le32(tag);
	f->dir[i].off = cpu_to_le32(off - CONFIG_DATA_OFF);
	f->dir[i].len = cpu_to_le32(len);
}

static inline void config_load(struct config_fixture *f)
{
	memset(f, 0, sizeof(*f));
	f->header.magic = cpu_to_le64(UPATCH_MAGIC);
	f->header.version = cpu_to_le32(UPATCH_VERSION);
	f->header.type = cpu_to_le32(UPATCH_TYPE_SIGNED_BPF);
	memcpy(f->header.name, "cfg", sizeof("cfg"));
	f->header.signature_off =
		cpu_to_le32(offsetof(struct config_fixture, signature));
	f->header.signature_len = cpu_to_le32(sizeof(f->signature));
	f->header.loader_insns_off =
		cpu_to_le32(offsetof(struct config_fixture, insns));
	f->header.loader_insns_len = cpu_to_le32(sizeof(f->insns));
	f->header.data_off = cpu_to_le32(CONFIG_DATA_OFF);
	f->header.data_len = cpu_to_le32(sizeof(*f) - CONFIG_DATA_OFF);
	f->header.nr_maps = cpu_to_le32(1);
	memset(f->insns, 'x', sizeof(f->insns));
	memcpy(f->name, "cfg", sizeof("cfg"));
	config_binding(&f->binding, "base", "cfg_slots");
	config_section(f, 0, UPATCH_SECTION_NAME,
		       offsetof(struct config_fixture, name), sizeof(f->name));
	config_section(f, 1, UPATCH_SECTION_CONFIG,
		       offsetof(struct config_fixture, binding),
		       sizeof(f->binding));
	f->trailer.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC);
	f->trailer.version = cpu_to_le32(UPATCH_SIGNED_VERSION);
	f->trailer.dir_off =
		cpu_to_le32(offsetof(struct config_fixture, dir) -
			    CONFIG_DATA_OFF);
	f->trailer.nr_sections = cpu_to_le32(2);
}

/* A config upatch at path below dir, whose first byte is 'P'. */
static inline void config_write(int dir, const char *path)
{
	struct config_fixture f;
	int fd;

	config_load(&f);
	fd = openat(dir, path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, &f, sizeof(f)), 0);
	ASSERT_EQ(close(fd), 0);
}

#endif /* SHIRUDO_TEST_CONFIG_UPATCH_H */

/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TEST_ELF_H
#define SHIRUDO_TEST_ELF_H

/* A suite includes this one itself, above the shirudo headers that poison its types. */
#include <elf.h>
#include <string.h>

#include <linux/types.h>

#include "io.h"
#include "unit.h"

#define ELF_TEST_BUILD_ID_LEN	20
#define ELF_TEST_BUILD_ID_HEX	"9512711d8b820c749301e4109ee03871a32a8404"

static const __u8 elf_test_build_id[ELF_TEST_BUILD_ID_LEN] = {
	0x95, 0x12, 0x71, 0x1d, 0x8b, 0x82, 0x0c, 0x74, 0x93, 0x01,
	0xe4, 0x10, 0x9e, 0xe0, 0x38, 0x71, 0xa3, 0x2a, 0x84, 0x04,
};

/* An ELF file of one note segment, which holds a GNU build ID. */
struct elf_test_file {
	Elf64_Ehdr	ehdr;
	Elf64_Phdr	phdr;
	Elf64_Nhdr	nhdr;
	char		name[sizeof("GNU")];
	__u8		id[ELF_TEST_BUILD_ID_LEN];
};

/* Writes such a file with elf_test_build_id to fd. */
static inline void elf_test_write(int fd)
{
	struct elf_test_file file = {
		.ehdr = {
			.e_ident = {
				ELFMAG0, ELFMAG1, ELFMAG2, ELFMAG3,
				ELFCLASS64, ELFDATA2LSB, EV_CURRENT,
			},
			.e_type = ET_DYN,
			.e_machine = EM_X86_64,
			.e_version = EV_CURRENT,
			.e_phoff = offsetof(struct elf_test_file, phdr),
			.e_ehsize = sizeof(Elf64_Ehdr),
			.e_phentsize = sizeof(Elf64_Phdr),
			.e_phnum = 1,
		},
		.phdr = {
			.p_type = PT_NOTE,
			.p_offset = offsetof(struct elf_test_file, nhdr),
			.p_filesz = sizeof(Elf64_Nhdr) + sizeof("GNU") + ELF_TEST_BUILD_ID_LEN,
			.p_memsz = sizeof(Elf64_Nhdr) + sizeof("GNU") + ELF_TEST_BUILD_ID_LEN,
			.p_align = 4,
		},
		.nhdr = {
			.n_namesz = sizeof("GNU"),
			.n_descsz = ELF_TEST_BUILD_ID_LEN,
			.n_type = NT_GNU_BUILD_ID,
		},
		.name = "GNU",
	};

	memcpy(file.id, elf_test_build_id, sizeof(file.id));
	ASSERT_EQ(write_complete(fd, &file, sizeof(file)), 0);
}

#endif /* SHIRUDO_TEST_ELF_H */

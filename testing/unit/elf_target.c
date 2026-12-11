// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "elf_target.h"
#include "io.h"
#include "unit.h"

#define BUILD_ID_LEN	20

/* An ELF file of one note segment, which holds a GNU build ID. */
struct note_file {
	Elf64_Ehdr	ehdr;
	Elf64_Phdr	phdr;
	Elf64_Nhdr	nhdr;
	char		name[sizeof("GNU")];
	__u8		id[BUILD_ID_LEN];
};

static const __u8 build_id[BUILD_ID_LEN] = {
	0x95, 0x12, 0x71, 0x1d, 0x8b, 0x82, 0x0c, 0x74, 0x93, 0x01,
	0xe4, 0x10, 0x9e, 0xe0, 0x38, 0x71, 0xa3, 0x2a, 0x84, 0x04,
};

static int file_with_build_id(void)
{
	struct note_file file = {
		.ehdr = {
			.e_ident = {
				ELFMAG0, ELFMAG1, ELFMAG2, ELFMAG3,
				ELFCLASS64, ELFDATA2LSB, EV_CURRENT,
			},
			.e_type = ET_DYN,
			.e_machine = EM_X86_64,
			.e_version = EV_CURRENT,
			.e_phoff = offsetof(struct note_file, phdr),
			.e_ehsize = sizeof(Elf64_Ehdr),
			.e_phentsize = sizeof(Elf64_Phdr),
			.e_phnum = 1,
		},
		.phdr = {
			.p_type = PT_NOTE,
			.p_offset = offsetof(struct note_file, nhdr),
			.p_filesz = sizeof(Elf64_Nhdr) + sizeof("GNU") + BUILD_ID_LEN,
			.p_memsz = sizeof(Elf64_Nhdr) + sizeof("GNU") + BUILD_ID_LEN,
			.p_align = 4,
		},
		.nhdr = {
			.n_namesz = sizeof("GNU"),
			.n_descsz = BUILD_ID_LEN,
			.n_type = NT_GNU_BUILD_ID,
		},
		.name = "GNU",
	};
	int fd = memfd_create("build-id", MFD_CLOEXEC);

	if (fd < 0)
		return -errno;
	memcpy(file.id, build_id, sizeof(build_id));
	if (write_complete(fd, &file, sizeof(file))) {
		close(fd);
		return -EIO;
	}
	return fd;
}

static void verify_takes_the_build_id_of_the_file(void)
{
	int fd = file_with_build_id();

	ASSERT_TRUE(fd >= 0);
	EXPECT_EQ(elf_build_id_verify_fd(fd, build_id, sizeof(build_id)), 0);
	close(fd);
}

static void verify_refuses_another_build_id(void)
{
	__u8 other[BUILD_ID_LEN];
	int fd = file_with_build_id();

	ASSERT_TRUE(fd >= 0);
	memcpy(other, build_id, sizeof(other));
	other[BUILD_ID_LEN - 1] ^= 1;
	EXPECT_EQ(elf_build_id_verify_fd(fd, other, sizeof(other)), -ESTALE);
	close(fd);
}

static void verify_refuses_a_prefix_of_the_build_id(void)
{
	int fd = file_with_build_id();

	ASSERT_TRUE(fd >= 0);
	EXPECT_EQ(elf_build_id_verify_fd(fd, build_id, BUILD_ID_LEN - 1), -ESTALE);
	EXPECT_EQ(elf_build_id_verify_fd(fd, build_id, 0), -ESTALE);
	close(fd);
}

static void verify_refuses_a_file_that_is_no_elf(void)
{
	static const char text[] = "#!/bin/sh\n";
	int fd = memfd_create("script", MFD_CLOEXEC);

	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, text, sizeof(text) - 1), 0);
	EXPECT_EQ(elf_build_id_verify_fd(fd, build_id, sizeof(build_id)), -ESTALE);
	close(fd);
}

static void write_file(const char *name, const char *text)
{
	int fd = open(name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);

	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, text, strlen(text)), 0);
	close(fd);
}

/* The scratch directory as a root, in which "/library" is its file. */
static int root_here(void)
{
	int root = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);

	ASSERT_TRUE(root >= 0);
	return root;
}

/* The file is opened again through a procfs that only root may mount. */
static void need_root(void)
{
	if (geteuid())
		unit_skip("needs root to mount a procfs");
}

static void open_gives_the_file_and_its_status(void)
{
	struct unit_tmpdir tmp;
	struct stat st, opened;
	char byte = 0;
	int root, fd;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-elf-target");
	write_file("library", "x");
	root = root_here();
	fd = elf_target_open(root, "/library", &st);
	ASSERT_TRUE(fd >= 0);
	EXPECT_EQ(st.st_size, 1);
	ASSERT_EQ(fstat(fd, &opened), 0);
	EXPECT_TRUE(opened.st_ino == st.st_ino && opened.st_dev == st.st_dev);
	EXPECT_EQ(read(fd, &byte, 1), 1);
	EXPECT_EQ(byte, 'x');
	close(fd);
	close(root);
	unlink("library");
	unit_tmpdir_leave(&tmp);
}

/* An absolute link, which a process with that root follows inside it. */
static void open_follows_a_symbolic_link_in_its_root(void)
{
	struct unit_tmpdir tmp;
	struct stat st, target;
	int root, fd;

	need_root();
	unit_tmpdir_enter(&tmp, "shirudo-unit-elf-target");
	write_file("library.so.3.5", "x");
	ASSERT_EQ(symlink("/library.so.3.5", "library.so.3"), 0);
	ASSERT_EQ(stat("library.so.3.5", &target), 0);
	root = root_here();
	fd = elf_target_open(root, "/library.so.3", &st);
	ASSERT_TRUE(fd >= 0);
	EXPECT_TRUE(st.st_ino == target.st_ino);
	close(fd);
	close(root);
	unlink("library.so.3");
	unlink("library.so.3.5");
	unit_tmpdir_leave(&tmp);
}

/* A FIFO without a writer would hold an open for reading forever. */
static void open_refuses_what_is_no_regular_file(void)
{
	struct unit_tmpdir tmp;
	struct stat st;
	int root;

	unit_tmpdir_enter(&tmp, "shirudo-unit-elf-target");
	ASSERT_EQ(mkfifo("fifo", 0600), 0);
	ASSERT_EQ(mkdir("directory", 0700), 0);
	root = root_here();
	EXPECT_EQ(elf_target_open(root, "/fifo", &st), -ESTALE);
	EXPECT_EQ(elf_target_open(root, "/directory", &st), -ESTALE);
	EXPECT_EQ(elf_target_open(-1, "/dev/null", &st), -ESTALE);
	close(root);
	unlink("fifo");
	rmdir("directory");
	unit_tmpdir_leave(&tmp);
}

static void open_says_when_no_file_is_there(void)
{
	struct unit_tmpdir tmp;
	struct stat st;
	int root;

	unit_tmpdir_enter(&tmp, "shirudo-unit-elf-target");
	write_file("file", "x");
	root = root_here();
	EXPECT_EQ(elf_target_open(root, "/absent", &st), -ENOENT);
	EXPECT_EQ(elf_target_open(root, "/file/below", &st), -ENOTDIR);
	EXPECT_EQ(elf_target_open(root, "file", &st), -EINVAL);
	close(root);
	unlink("file");
	unit_tmpdir_leave(&tmp);
}

static const struct unit_case cases[] = {
	UNIT_CASE(verify_takes_the_build_id_of_the_file),
	UNIT_CASE(verify_refuses_another_build_id),
	UNIT_CASE(verify_refuses_a_prefix_of_the_build_id),
	UNIT_CASE(verify_refuses_a_file_that_is_no_elf),
	UNIT_CASE(open_gives_the_file_and_its_status),
	UNIT_CASE(open_follows_a_symbolic_link_in_its_root),
	UNIT_CASE(open_refuses_what_is_no_regular_file),
	UNIT_CASE(open_says_when_no_file_is_there),
	{}
};

UNIT_SUITE(elf_target, cases);

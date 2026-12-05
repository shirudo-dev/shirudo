// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

/*
 * A program for a program image of the test VM: what its task may do
 * with the device-mapper permission, and where its code may come from.
 * Each probe prints the errno it met, 0 for none. The paths are those of
 * the VM, where the image is mounted under the name probe: none comes
 * from the command line.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <linux/dm-ioctl.h>

#include "../../include/shirudo/misc.h"

#define PROBE_DEVICE "shirudo-permission-probe"
#define VERITY_DEVICE "shirudo-permission-verity"
#define VERITY_TABLE "/tmp/shirudo-permission-probe.table"
#define IMAGE_BIN "/run/shirudo/images/probe/usr/bin"
#define LABELLED IMAGE_BIN "/probe"
#define UNLABELLED IMAGE_BIN "/plain"
#define OUTSIDE "/bin/true"

static int dm_request(int fd, __u64 request)
{
	struct dm_ioctl io = {
		.version = { DM_VERSION_MAJOR, 0, 0 },
		.data_size = sizeof(io),
	};

	memcpy(io.name, PROBE_DEVICE, sizeof(PROBE_DEVICE));
	return ioctl(fd, request, &io) ? -errno : 0;
}

/* One verity target: its length in sectors, a blank and its parameters. */
struct verity_table {
	struct dm_ioctl io;
	struct dm_target_spec spec;
	char params[1024];
};

static void verity_request(struct verity_table *table, __u32 flags)
{
	memset(&table->io, 0, sizeof(table->io));
	table->io.version[0] = DM_VERSION_MAJOR;
	table->io.data_size = sizeof(*table);
	table->io.data_start = offsetof(struct verity_table, spec);
	table->io.flags = flags;
	memcpy(table->io.name, VERITY_DEVICE, sizeof(VERITY_DEVICE));
}

/* The table the test wrote for the next mapping, as dmsetup would take it. */
static int verity_table_read(struct verity_table *table)
{
	char line[sizeof(table->params) + 32], *params;
	__u64 sectors = 0;
	ssize_t len;
	int fd;

	fd = open(VERITY_TABLE, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	len = read(fd, line, sizeof(line) - 1);
	close(fd);
	if (len <= 0)
		return -EINVAL;
	line[len] = 0;
	if (line[len - 1] == '\n')
		line[len - 1] = 0;
	for (params = line; *params >= '0' && *params <= '9'; params++)
		sectors = sectors * 10 + (*params - '0');
	if (*params != ' ' || strlen(params + 1) >= sizeof(table->params))
		return -EINVAL;
	table->spec.length = sectors;
	memcpy(table->params, params + 1, strlen(params + 1) + 1);
	memcpy(table->spec.target_type, "verity", sizeof("verity"));
	return 0;
}

/*
 * A dm-verity mapping that this task makes, not the runtime: created,
 * loaded with the table of the test and resumed, as veritysetup does it.
 */
static int probe_verity_map(__u32 *device)
{
	static struct verity_table table;
	int fd, ret;

	ret = verity_table_read(&table);
	if (ret)
		return ret;
	fd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	verity_request(&table, 0);
	ret = ioctl(fd, DM_DEV_CREATE, &table) ? -errno : 0;
	if (!ret) {
		verity_request(&table, DM_READONLY_FLAG);
		table.io.target_count = 1;
		ret = ioctl(fd, DM_TABLE_LOAD, &table) ? -errno : 0;
	}
	if (!ret) {
		verity_request(&table, DM_READONLY_FLAG);
		ret = ioctl(fd, DM_DEV_SUSPEND, &table) ? -errno : 0;
	}
	if (!ret)
		*device = minor(table.io.dev);
	close(fd);
	return ret;
}

/* udev opens a device to look at it, which keeps a removal waiting. */
static int probe_verity_unmap(void)
{
	const struct timespec pause = { .tv_nsec = 100 * 1000 * 1000 };
	static struct verity_table table;
	int fd, ret, tries;

	fd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	for (tries = 0; tries < 100; tries++) {
		verity_request(&table, 0);
		ret = ioctl(fd, DM_DEV_REMOVE, &table) ? -errno : 0;
		if (ret != -EBUSY)
			break;
		nanosleep(&pause, NULL);
	}
	close(fd);
	return ret;
}

/* A mapping without a table, made and removed: the guard sees both calls. */
static int probe_dm(void)
{
	int fd, ret;

	fd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	ret = dm_request(fd, DM_DEV_CREATE);
	if (!ret)
		ret = dm_request(fd, DM_DEV_REMOVE);
	close(fd);
	return ret;
}

/* An executable mapping of path, or of no file. */
static int probe_map(const char *path)
{
	int fd = -1, ret = 0;
	void *code;

	if (path) {
		fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			return -errno;
	}
	code = mmap(NULL, 4096, PROT_READ | PROT_EXEC,
		    MAP_PRIVATE | (path ? 0 : MAP_ANONYMOUS), fd, 0);
	if (code == MAP_FAILED)
		ret = -errno;
	else
		munmap(code, 4096);
	if (fd >= 0)
		close(fd);
	return ret;
}

/* Run the image's labelled or unlabelled program, to probe the DM guard. */
static int exec_dm(const char *path)
{
	char name[] = "probe", command[] = "dm";
	char *const args[] = { name, command, NULL };

	execv(path, args);
	printf("exec=%d\n", errno);
	return 1;
}

int main(int argc, char **argv)
{
	const char *command = argc > 1 ? argv[1] : "";
	__u32 device = 0;
	pid_t child;
	int status;

	if (!strcmp(command, "dm")) {
		printf("dm=%d\n", -probe_dm());
	} else if (!strcmp(command, "fork-dm")) {
		child = fork();
		if (child < 0)
			return 1;
		if (!child) {
			printf("dm=%d\n", -probe_dm());
			return 0;
		}
		if (waitpid(child, &status, 0) != child)
			return 1;
	} else if (!strcmp(command, "map-image")) {
		printf("map=%d\n", -probe_map(UNLABELLED));
	} else if (!strcmp(command, "map-outside")) {
		printf("map=%d\n", -probe_map(OUTSIDE));
	} else if (!strcmp(command, "map-anonymous")) {
		printf("map=%d\n", -probe_map(NULL));
	} else if (!strcmp(command, "exec-labelled")) {
		return exec_dm(LABELLED);
	} else if (!strcmp(command, "exec-unlabelled")) {
		return exec_dm(UNLABELLED);
	} else if (!strcmp(command, "verity-map")) {
		printf("map=%d\n", -probe_verity_map(&device));
		printf("minor=%u\n", device);
	} else if (!strcmp(command, "verity-unmap")) {
		printf("unmap=%d\n", -probe_verity_unmap());
	} else if (!strcmp(command, "wait")) {
		printf("pid=%d\n", getpid());
		fflush(stdout);
		pause();
	} else {
		return 2;
	}
	return 0;
}

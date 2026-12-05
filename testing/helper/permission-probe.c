// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

/*
 * A program for a program image of the test VM: what its task may do
 * with the device-mapper and bpf permissions, and where its code may come
 * from. Each probe prints the errno it met, 0 for none. The paths are
 * those of the VM, where the image is mounted under the name probe: none
 * comes from the command line.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/dm-ioctl.h>

#include "../../include/shirudo/misc.h"

#define PROBE_DEVICE "shirudo-permission-probe"
#define VERITY_DEVICE "shirudo-permission-verity"
#define VERITY_TABLE "/tmp/shirudo-permission-probe.table"
#define IMAGE_BIN "/run/shirudo/images/probe/usr/bin"
#define LABELLED IMAGE_BIN "/probe"
#define UNLABELLED IMAGE_BIN "/plain"
#define OUTSIDE "/bin/true"
#define CGROUP "/sys/fs/cgroup/shirudo-permission-probe"
#define RUNTIME_PIN "/run/shirudo/bpffs/devices"
#define PROBE_PIN "/run/shirudo/bpffs/shirudo-permission-probe"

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

/* Load the table and resume the device, which puts the table in place. */
static int verity_table_swap(int fd, struct verity_table *table)
{
	verity_request(table, DM_READONLY_FLAG);
	table->io.target_count = 1;
	if (ioctl(fd, DM_TABLE_LOAD, table))
		return -errno;
	verity_request(table, DM_READONLY_FLAG);
	return ioctl(fd, DM_DEV_SUSPEND, table) ? -errno : 0;
}

/*
 * A dm-verity mapping that this task makes, not the runtime: created,
 * loaded with the table of the test and resumed, as veritysetup does it.
 * A reload gives the mapping that exists the table the test wrote since.
 */
static int probe_verity_map(bool reload, __u32 *device)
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
	if (!reload && ioctl(fd, DM_DEV_CREATE, &table))
		ret = -errno;
	if (!ret)
		ret = verity_table_swap(fd, &table);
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

/* Run the image's labelled or unlabelled program on one of its probes. */
static int exec_probe(const char *path, char *command)
{
	char name[] = "probe";
	char *const args[] = { name, command, NULL };

	execv(path, args);
	printf("exec=%d\n", errno);
	return 1;
}

static int bpf(int command, union bpf_attr *attr)
{
	int ret = syscall(__NR_bpf, command, attr, sizeof(*attr));

	return ret < 0 ? -errno : ret;
}

#define INSN(op, dst, src, offset, value) \
	{ .code = (op), .dst_reg = (dst), .src_reg = (src), .off = (offset), \
	  .imm = (value) }
#define RETURN(value) \
	INSN(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, value), \
	INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)

/* A cgroup device program that refuses /dev/full, 1:7, and nothing else. */
static const struct bpf_insn device_filter[] = {
	INSN(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_2, BPF_REG_1,
	     offsetof(struct bpf_cgroup_dev_ctx, major), 0),
	INSN(BPF_JMP | BPF_JNE | BPF_K, BPF_REG_2, 0, 4, 1),
	INSN(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_2, BPF_REG_1,
	     offsetof(struct bpf_cgroup_dev_ctx, minor), 0),
	INSN(BPF_JMP | BPF_JNE | BPF_K, BPF_REG_2, 0, 2, 7),
	RETURN(0),
	RETURN(1),
};

/* The smallest program of any type. */
static const struct bpf_insn nothing[] = {
	RETURN(0),
};

/* A helper called with eight bytes of stack, their size and zero. */
#define HELPER_CALL(helper) { \
	INSN(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_1, BPF_REG_10, 0, 0), \
	INSN(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_1, 0, 0, -8), \
	INSN(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_2, 0, 0, 8), \
	INSN(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_3, 0, 0, 0), \
	INSN(BPF_JMP | BPF_CALL, 0, 0, 0, helper), \
	RETURN(1), \
}

static const struct bpf_insn reads_comm[] =
	HELPER_CALL(BPF_FUNC_get_current_comm);
static const struct bpf_insn reads_kernel[] =
	HELPER_CALL(BPF_FUNC_probe_read_kernel);
static const struct bpf_insn writes_user[] =
	HELPER_CALL(BPF_FUNC_probe_write_user);

static char verifier_log[65536];

/* A descriptor of the loaded program, or the errno of the refusal. */
static int program_load(__u32 type, __u32 attach, const struct bpf_insn *insns,
			size_t count)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.prog_type = type;
	attr.expected_attach_type = attach;
	attr.insns = ptr_to_u64(insns);
	attr.insn_cnt = count;
	attr.license = ptr_to_u64("GPL");
	attr.log_buf = ptr_to_u64(verifier_log);
	attr.log_size = sizeof(verifier_log);
	attr.log_level = 1;
	verifier_log[0] = 0;
	return bpf(BPF_PROG_LOAD, &attr);
}

static int device_filter_load(void)
{
	return program_load(BPF_PROG_TYPE_CGROUP_DEVICE, BPF_CGROUP_DEVICE,
			    device_filter, ARRAY_SIZE(device_filter));
}

/* Whether a descriptor came back, as the errno of the call or 0. */
static int closed(int fd)
{
	if (fd < 0)
		return -fd;
	close(fd);
	return 0;
}

static int opens(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	return fd < 0 ? errno : closed(fd);
}

static int write_pid(const char *path)
{
	char pid[16];
	int fd, len, ret;

	len = snprintf(pid, sizeof(pid), "%d", getpid());
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	ret = write(fd, pid, len) == len ? 0 : -errno;
	close(fd);
	return ret;
}

static int cgroup_attach(int command, int cgroup, int program)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.target_fd = cgroup;
	attr.attach_bpf_fd = program;
	attr.attach_type = BPF_CGROUP_DEVICE;
	if (command == BPF_PROG_ATTACH)
		attr.attach_flags = BPF_F_ALLOW_MULTI;
	return bpf(command, &attr);
}

static int cgroup_link(int cgroup, int program)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.link_create.prog_fd = program;
	attr.link_create.target_fd = cgroup;
	attr.link_create.attach_type = BPF_CGROUP_DEVICE;
	return bpf(BPF_LINK_CREATE, &attr);
}

/*
 * What a container runtime does for the devices of a container: a cgroup
 * device program, loaded without a signature and attached to a cgroup of
 * this task, first as runc attaches it and then through a link.
 */
static void probe_device_filter(void)
{
	int cgroup, program, link, ret;

	if (mkdir(CGROUP, 0755) && errno != EEXIST) {
		printf("cgroup=%d\n", errno);
		return;
	}
	cgroup = open(CGROUP, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ret = cgroup < 0 ? -errno : write_pid(CGROUP "/cgroup.procs");
	printf("cgroup=%d\n", -ret);
	program = device_filter_load();
	printf("load=%d\n", program < 0 ? -program : 0);
	printf("attach=%d\n", -cgroup_attach(BPF_PROG_ATTACH, cgroup, program));
	printf("full=%d null=%d\n", opens("/dev/full"), opens("/dev/null"));
	printf("detach=%d\n", -cgroup_attach(BPF_PROG_DETACH, cgroup, program));
	printf("detached=%d\n", opens("/dev/full"));
	link = cgroup_link(cgroup, program);
	printf("link=%d\n", link < 0 ? -link : 0);
	printf("linked=%d\n", opens("/dev/full"));
	if (link >= 0)
		close(link);
	printf("unlinked=%d\n", opens("/dev/full"));
	if (program >= 0)
		close(program);
	if (cgroup >= 0)
		close(cgroup);
	write_pid("/sys/fs/cgroup/cgroup.procs");
	rmdir(CGROUP);
}

/* The program types that look inside the kernel, and their attachments. */
static void probe_refused_types(void)
{
	static const struct {
		const char *name;
		__u32 type;
		__u32 attach;
	} types[] = {
		{ "kprobe", BPF_PROG_TYPE_KPROBE, 0 },
		{ "tracepoint", BPF_PROG_TYPE_TRACEPOINT, 0 },
		{ "raw-tracepoint", BPF_PROG_TYPE_RAW_TRACEPOINT, 0 },
		{ "perf-event", BPF_PROG_TYPE_PERF_EVENT, 0 },
		{ "fentry", BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY },
		{ "lsm", BPF_PROG_TYPE_LSM, BPF_LSM_MAC },
		{ "struct-ops", BPF_PROG_TYPE_STRUCT_OPS, 0 },
		{ "syscall", BPF_PROG_TYPE_SYSCALL, 0 },
		{ "extension", BPF_PROG_TYPE_EXT, 0 },
	};
	union bpf_attr attr;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(types); i++)
		printf("%s=%d\n", types[i].name,
		       closed(program_load(types[i].type, types[i].attach,
					   nothing, ARRAY_SIZE(nothing))));
	memset(&attr, 0, sizeof(attr));
	printf("raw-tracepoint-open=%d\n",
	       closed(bpf(BPF_RAW_TRACEPOINT_OPEN, &attr)));
	printf("test-run=%d\n", -bpf(BPF_PROG_TEST_RUN, &attr));
	attr.link_create.attach_type = BPF_PERF_EVENT;
	printf("perf-link=%d\n", closed(bpf(BPF_LINK_CREATE, &attr)));
	attr.link_create.attach_type = BPF_TRACE_FENTRY;
	printf("fentry-link=%d\n", closed(bpf(BPF_LINK_CREATE, &attr)));
	memset(&attr, 0, sizeof(attr));
	attr.attach_type = BPF_LSM_MAC;
	printf("lsm-attach=%d\n", -bpf(BPF_PROG_ATTACH, &attr));
}

/* Whether the verifier named the helper it refused the last program. */
static int refused_helper(const char *helper)
{
	return strstr(verifier_log, helper) ? 1 : 0;
}

/*
 * A cgroup device program gets the helpers of its type and neither the
 * one that reads kernel memory at any address nor the one that writes
 * user memory.
 */
static void probe_helpers(void)
{
	printf("comm=%d\n",
	       closed(program_load(BPF_PROG_TYPE_CGROUP_DEVICE,
				   BPF_CGROUP_DEVICE, reads_comm,
				   ARRAY_SIZE(reads_comm))));
	printf("read-kernel=%d\n",
	       closed(program_load(BPF_PROG_TYPE_CGROUP_DEVICE,
				   BPF_CGROUP_DEVICE, reads_kernel,
				   ARRAY_SIZE(reads_kernel))));
	printf("read-kernel-named=%d\n",
	       refused_helper("bpf_probe_read_kernel"));
	printf("write-user=%d\n",
	       closed(program_load(BPF_PROG_TYPE_CGROUP_DEVICE,
				   BPF_CGROUP_DEVICE, writes_user,
				   ARRAY_SIZE(writes_user))));
	printf("write-user-named=%d\n",
	       refused_helper("bpf_probe_write_user"));
}

static int map_create(__u32 type)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.map_type = type;
	attr.key_size = sizeof(__u32);
	attr.value_size = sizeof(__u64);
	attr.max_entries = 4;
	return bpf(BPF_MAP_CREATE, &attr);
}

static int map_element(int command, int map, __u32 *key, __u64 *value)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.map_fd = map;
	attr.key = ptr_to_u64(key);
	attr.value = ptr_to_u64(value);
	return bpf(command, &attr);
}

/* The id of the map behind a descriptor, 0 when it cannot be told. */
static __u32 map_id(int map)
{
	struct bpf_map_info info = {};
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.info.bpf_fd = map;
	attr.info.info_len = sizeof(info);
	attr.info.info = ptr_to_u64(&info);
	return bpf(BPF_OBJ_GET_INFO_BY_FD, &attr) ? 0 : info.id;
}

/* The smallest type information: one 32-bit signed integer named int. */
static int btf_load(void)
{
	static const struct {
		struct btf_header header;
		struct btf_type type;
		__u32 encoding;
		char strings[5];
	} __attribute__((packed)) btf = {
		.header = {
			.magic = BTF_MAGIC,
			.version = BTF_VERSION,
			.hdr_len = sizeof(struct btf_header),
			.type_len = sizeof(struct btf_type) + sizeof(__u32),
			.str_off = sizeof(struct btf_type) + sizeof(__u32),
			.str_len = 5,
		},
		.type = {
			.name_off = 1,
			.info = BTF_KIND_INT << 24,
			.size = 4,
		},
		.encoding = (BTF_INT_SIGNED << 24) | 32,
		.strings = "\0int",
	};
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.btf = ptr_to_u64(&btf);
	attr.btf_size = sizeof(btf);
	return bpf(BPF_BTF_LOAD, &attr);
}

/*
 * A map of this task's own: created, written, read, emptied, bound to a
 * program and frozen. By id it is as closed to this task as any other
 * map, and a struct_ops map is not among the types it may create.
 */
static void probe_own_map(void)
{
	__u64 value = 42, read = 0;
	union bpf_attr attr;
	int map, program;
	__u32 key = 1;

	map = map_create(BPF_MAP_TYPE_HASH);
	printf("create=%d\n", map < 0 ? -map : 0);
	printf("update=%d\n",
	       -map_element(BPF_MAP_UPDATE_ELEM, map, &key, &value));
	printf("lookup=%d\n",
	       -map_element(BPF_MAP_LOOKUP_ELEM, map, &key, &read));
	printf("value=%llu\n", read);
	printf("delete=%d\n",
	       -map_element(BPF_MAP_DELETE_ELEM, map, &key, NULL));
	program = device_filter_load();
	memset(&attr, 0, sizeof(attr));
	attr.prog_bind_map.prog_fd = program;
	attr.prog_bind_map.map_fd = map;
	printf("bind=%d\n", -bpf(BPF_PROG_BIND_MAP, &attr));
	memset(&attr, 0, sizeof(attr));
	attr.map_fd = map;
	printf("freeze=%d\n", -bpf(BPF_MAP_FREEZE, &attr));
	memset(&attr, 0, sizeof(attr));
	attr.map_id = map_id(map);
	printf("by-id=%d\n", closed(bpf(BPF_MAP_GET_FD_BY_ID, &attr)));
	printf("struct-ops=%d\n", closed(map_create(BPF_MAP_TYPE_STRUCT_OPS)));
	printf("btf=%d\n", closed(btf_load()));
	if (program >= 0)
		close(program);
	if (map >= 0)
		close(map);
}

/*
 * How many objects the kernel lists under one of the three id commands,
 * and how many of them this task gets a descriptor for.
 */
static void count_by_id(const char *name, int next, int open_by_id)
{
	__u32 listed = 0, opened = 0;
	union bpf_attr attr;
	__u32 id = 0;
	int fd;

	for (;;) {
		memset(&attr, 0, sizeof(attr));
		attr.start_id = id;
		if (bpf(next, &attr))
			break;
		id = attr.next_id;
		listed++;
		memset(&attr, 0, sizeof(attr));
		attr.map_id = id;
		fd = bpf(open_by_id, &attr);
		if (fd >= 0) {
			opened++;
			close(fd);
		}
	}
	printf("%s=%s %s-opened=%u\n", name, listed ? "some" : "none", name,
	       opened);
}

/*
 * The maps, links and programs on a target are the runtime's and those of
 * its signed programs: none opens by id or by pin, no link is detached or
 * updated, and nothing is pinned beside the runtime's pins.
 */
static void probe_runtime_objects(void)
{
	union bpf_attr attr;
	int program;

	count_by_id("maps", BPF_MAP_GET_NEXT_ID, BPF_MAP_GET_FD_BY_ID);
	count_by_id("links", BPF_LINK_GET_NEXT_ID, BPF_LINK_GET_FD_BY_ID);
	count_by_id("programs", BPF_PROG_GET_NEXT_ID, BPF_PROG_GET_FD_BY_ID);
	memset(&attr, 0, sizeof(attr));
	printf("link-detach=%d\n", -bpf(BPF_LINK_DETACH, &attr));
	printf("link-update=%d\n", -bpf(BPF_LINK_UPDATE, &attr));
	attr.pathname = ptr_to_u64(RUNTIME_PIN);
	printf("pin-open=%d\n", closed(bpf(BPF_OBJ_GET, &attr)));
	program = device_filter_load();
	attr.pathname = ptr_to_u64(PROBE_PIN);
	attr.bpf_fd = program;
	printf("pin=%d\n", -bpf(BPF_OBJ_PIN, &attr));
	if (program >= 0)
		close(program);
}

int main(int argc, char **argv)
{
	const char *command = argc > 1 ? argv[1] : "";
	char dm[] = "dm", bpf_load[] = "bpf-load";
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
		return exec_probe(LABELLED, dm);
	} else if (!strcmp(command, "exec-unlabelled")) {
		return exec_probe(UNLABELLED, dm);
	} else if (!strcmp(command, "bpf-load")) {
		printf("load=%d\n", closed(device_filter_load()));
	} else if (!strcmp(command, "bpf-fork-load")) {
		child = fork();
		if (child < 0)
			return 1;
		if (!child) {
			printf("load=%d\n", closed(device_filter_load()));
			return 0;
		}
		if (waitpid(child, &status, 0) != child)
			return 1;
	} else if (!strcmp(command, "bpf-exec-unlabelled")) {
		return exec_probe(UNLABELLED, bpf_load);
	} else if (!strcmp(command, "bpf-device")) {
		probe_device_filter();
	} else if (!strcmp(command, "bpf-refused")) {
		probe_refused_types();
	} else if (!strcmp(command, "bpf-helpers")) {
		probe_helpers();
	} else if (!strcmp(command, "bpf-map")) {
		probe_own_map();
	} else if (!strcmp(command, "bpf-runtime-objects")) {
		probe_runtime_objects();
	} else if (!strcmp(command, "verity-map")) {
		printf("map=%d\n", -probe_verity_map(false, &device));
		printf("minor=%u\n", device);
	} else if (!strcmp(command, "verity-reload")) {
		printf("reload=%d\n", -probe_verity_map(true, &device));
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

// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <shirudo/string.h>

#include "bpf/lib/java_metrics_abi.h"
#include "java_agent.h"
#include "java_metrics.h"
#include "java_metrics_test.h"
#include "unit.h"

static struct java_metrics_registration issued, bridge;
static int issued_fd, bridge_fd;
static bool eligible = true;
static __u8 shield_version;

int __wrap_java_agent_payload(const char *name, __u8 *payload)
{
	EXPECT_STREQ(name, JAVA_METRICS_SHIELD);
	memset(payload, shield_version, JAVA_METRICS_DIGEST_LEN);
	return 0;
}

int __wrap_bpf_obj_get(const char *path)
{
	int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);

	if (!strcmp(strrchr(path, '/'), "/" JAVA_METRICS_ISSUED_MAP))
		issued_fd = fd;
	else
		bridge_fd = fd;
	return fd;
}

int __wrap_bpf_map_get_info_by_fd(int fd, struct bpf_map_info *info, __u32 *len)
{
	info->type = BPF_MAP_TYPE_TASK_STORAGE;
	info->key_size = sizeof(int);
	info->value_size = sizeof(issued);
	return strscpy(info->name, fd == issued_fd ? JAVA_METRICS_ISSUED_MAP :
		      JAVA_METRICS_MAP, sizeof(info->name)) < 0 ? -1 : 0;
}

int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value)
{
	if (!eligible) {
		errno = ENOENT;
		return -1;
	}
	memcpy(value, fd == issued_fd ? &issued : &bridge, sizeof(issued));
	return 0;
}

int __wrap_bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
	memcpy(fd == issued_fd ? &issued : &bridge, value, sizeof(issued));
	return 0;
}

static void registration_read(char line[JAVA_METRICS_NONCE_LEN + 2])
{
	int fds[2];

	ASSERT_EQ(pipe(fds), 0);
	ASSERT_EQ(java_metrics_register(12, fds[1]), 0);
	ASSERT_EQ(read(fds[0], line, JAVA_METRICS_NONCE_LEN + 2), JAVA_METRICS_NONCE_LEN + 2);
	close(fds[1]);
	close(fds[0]);
}

static int finish_with(const char *nonce, size_t len, bool attached)
{
	int fds[2], ret;

	if (pipe(fds))
		return -errno;
	if (write(fds[1], nonce, len) != (ssize_t)len) {
		close(fds[1]);
		close(fds[0]);
		return -EIO;
	}
	close(fds[1]);
	ret = java_metrics_finish(12, fds[0], attached);
	close(fds[0]);
	return ret;
}

static void nonce_survives_bridge_reload(void)
{
	char old[JAVA_METRICS_NONCE_LEN + 2], again[sizeof(old)];

	registration_read(old);
	ASSERT_EQ(old[0], '1');
	EXPECT_EQ(finish_with(old + 1, JAVA_METRICS_NONCE_LEN, true), -EAGAIN);
	bridge.received = 1;
	ASSERT_EQ(finish_with(old + 1, JAVA_METRICS_NONCE_LEN, true), 0);
	memset(&bridge, 0, sizeof(bridge));
	registration_read(again);
	EXPECT_EQ(again[0], '2');
	EXPECT_MEMEQ(again + 1, old + 1, JAVA_METRICS_NONCE_LEN);
	EXPECT_MEMEQ(bridge.nonce, old + 1, JAVA_METRICS_NONCE_LEN);
}

static void revoke_requires_the_issued_nonce(void)
{
	char line[JAVA_METRICS_NONCE_LEN + 2];

	registration_read(line);
	ASSERT_EQ(line[0], '1');
	EXPECT_EQ(finish_with(line + 1, JAVA_METRICS_NONCE_LEN - 1, false), -EINVAL);
	EXPECT_EQ(finish_with(line, JAVA_METRICS_NONCE_LEN, false), -ESTALE);
	EXPECT_MEMEQ(issued.nonce, line + 1, JAVA_METRICS_NONCE_LEN);
	EXPECT_EQ(finish_with(line + 1, JAVA_METRICS_NONCE_LEN, false), 0);
	EXPECT_EQ(issued.nonce[0], 0);
	EXPECT_EQ(bridge.nonce[0], 0);
}

static void unobserved_process_cannot_enroll(void)
{
	eligible = false;
	EXPECT_EQ(java_metrics_register(12, -1), -ENOENT);
}

static void replaced_shield_needs_a_fresh_jvm(void)
{
	char line[JAVA_METRICS_NONCE_LEN + 2];

	registration_read(line);
	shield_version++;
	EXPECT_EQ(java_metrics_register(12, -1), -ESTALE);
	EXPECT_MEMEQ(issued.nonce, line + 1, JAVA_METRICS_NONCE_LEN);
}

static const struct unit_case cases[] = {
	UNIT_CASE(nonce_survives_bridge_reload),
	UNIT_CASE(revoke_requires_the_issued_nonce),
	UNIT_CASE(unobserved_process_cannot_enroll),
	UNIT_CASE(replaced_shield_needs_a_fresh_jvm),
	{}
};

UNIT_SUITE(java_metrics, cases);

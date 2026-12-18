// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <limits.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <shirudo/string.h>

#include "bpf/lib/java_metrics_abi.h"
#include "hex.h"
#include "io.h"
#include "java_agent.h"
#include "java_metrics.h"
#include "malloc.h"
#include "paths.h"

static int registration_map_open(const char *upatch, const char *name)
{
	struct bpf_map_info info = {};
	__u32 len = sizeof(info);
	char path[PATH_MAX];
	int fd, ret;

	ret = upatch_pin_path(path, sizeof(path), upatch, "maps", name, NULL);
	if (ret)
		return ret;
	fd = bpf_obj_get(path);
	if (fd < 0)
		return -errno;
	if (bpf_map_get_info_by_fd(fd, &info, &len))
		ret = -errno;
	else if (info.type != BPF_MAP_TYPE_TASK_STORAGE ||
		 info.key_size != sizeof(int) ||
		 info.value_size != sizeof(struct java_metrics_registration) ||
		 strcmp(info.name, name))
		ret = -EINVAL;
	if (!ret)
		return fd;
	close(fd);
	return ret;
}

static int registration_nonce(struct java_metrics_registration *registration)
{
	__u8 bytes[JAVA_METRICS_NONCE_LEN / 2];
	char hex[JAVA_METRICS_NONCE_LEN + 1];
	ssize_t len;
	int ret = 0;

	do {
		len = getrandom(bytes, sizeof(bytes), 0);
	} while (len < 0 && errno == EINTR);
	if (len == sizeof(bytes)) {
		hex_encode(bytes, sizeof(bytes), hex);
		memcpy(registration->nonce, hex, sizeof(registration->nonce));
	} else {
		ret = len < 0 ? -errno : -EIO;
	}
	memzero_explicit(bytes, sizeof(bytes));
	memzero_explicit(hex, sizeof(hex));
	return ret;
}

static int issue_nonce(int map, int pidfd, struct java_metrics_registration *registration,
		       const __u8 digest[JAVA_METRICS_DIGEST_LEN], bool *created)
{
	int ret;

	if (bpf_map_lookup_elem(map, &pidfd, registration))
		return -errno;
	*created = !registration->nonce[0];
	if (!*created)
		return memneq_explicit(registration->digest, digest, sizeof(registration->digest)) ?
			-ESTALE : 0;
	memcpy(registration->digest, digest, sizeof(registration->digest));
	ret = registration_nonce(registration);
	if (ret)
		return ret;
	return bpf_map_update_elem(map, &pidfd, registration, BPF_EXIST) ? -errno : 0;
}

static int register_task(int issued, int bridge, int pidfd, int out,
			 const __u8 digest[JAVA_METRICS_DIGEST_LEN])
{
	struct java_metrics_registration registration = {}, revoked = {};
	char line[JAVA_METRICS_NONCE_LEN + 2];
	bool created;
	int ret;

	ret = issue_nonce(issued, pidfd, &registration, digest, &created);
	if (ret)
		goto done;
	if (bpf_map_update_elem(bridge, &pidfd, &registration, BPF_ANY)) {
		ret = -errno;
		goto rollback;
	}
	line[0] = created ? '1' : registration.attached ? '2' : '0';
	memcpy(line + 1, registration.nonce, sizeof(registration.nonce));
	line[sizeof(line) - 1] = '\n';
	ret = write_complete(out, line, sizeof(line));
	if (!ret)
		goto done;
rollback:
	if (created) {
		bpf_map_update_elem(bridge, &pidfd, &revoked, BPF_EXIST);
		bpf_map_update_elem(issued, &pidfd, &revoked, BPF_EXIST);
	}
done:
	memzero_explicit(&registration, sizeof(registration));
	memzero_explicit(line, sizeof(line));
	return ret;
}

int java_metrics_register(int pidfd, int out)
{
	__u8 digest[UPATCH_PAYLOAD_HASH_LEN];
	int issued, bridge, ret;

	ret = java_agent_payload(JAVA_METRICS_SHIELD, digest);
	if (ret)
		return ret;
	issued = registration_map_open(JAVA_METRICS_WATCH, JAVA_METRICS_ISSUED_MAP);
	if (issued < 0)
		return issued;
	bridge = registration_map_open(JAVA_METRICS_BRIDGE, JAVA_METRICS_MAP);
	if (bridge < 0) {
		close(issued);
		return bridge;
	}
	ret = register_task(issued, bridge, pidfd, out, digest);
	close(bridge);
	close(issued);
	return ret;
}

static int registration_received(int pidfd, const struct java_metrics_registration *current)
{
	struct java_metrics_registration bridge_registration = {};
	int bridge, ret = 0;

	bridge = registration_map_open(JAVA_METRICS_BRIDGE, JAVA_METRICS_MAP);
	if (bridge < 0)
		return bridge;
	if (bpf_map_lookup_elem(bridge, &pidfd, &bridge_registration))
		ret = -errno;
	else if (memneq_explicit(current->nonce, bridge_registration.nonce, sizeof(current->nonce)))
		ret = -ESTALE;
	else if (!bridge_registration.received)
		ret = -EAGAIN;
	memzero_explicit(&bridge_registration, sizeof(bridge_registration));
	close(bridge);
	return ret;
}

int java_metrics_finish(int pidfd, int in, bool attached)
{
	struct java_metrics_registration current = {}, revoked = {};
	void *nonce = NULL;
	size_t len = 0;
	int issued, bridge, ret;

	issued = registration_map_open(JAVA_METRICS_WATCH, JAVA_METRICS_ISSUED_MAP);
	if (issued < 0)
		return issued;
	ret = read_stream(in, JAVA_METRICS_NONCE_LEN + 1, &nonce, &len);
	if (ret)
		goto done;
	if (len != JAVA_METRICS_NONCE_LEN) {
		ret = -EINVAL;
		goto done;
	}
	if (bpf_map_lookup_elem(issued, &pidfd, &current)) {
		ret = -errno;
		goto done;
	}
	if (memneq_explicit(current.nonce, nonce, len)) {
		ret = -ESTALE;
		goto done;
	}
	if (attached) {
		ret = registration_received(pidfd, &current);
		if (ret)
			goto done;
		current.attached = 1;
	} else {
		bridge = registration_map_open(JAVA_METRICS_BRIDGE, JAVA_METRICS_MAP);
		if (bridge >= 0) {
			if (bpf_map_update_elem(bridge, &pidfd, &revoked, BPF_EXIST) &&
			    errno != ENOENT)
				ret = -errno;
			close(bridge);
		}
	}
	if (bpf_map_update_elem(issued, &pidfd, attached ? &current : &revoked, BPF_EXIST) &&
	    !ret)
		ret = -errno;
done:
	memzero_explicit(&current, sizeof(current));
	xfree(nonce, len + 1);
	close(issued);
	return ret;
}

/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_IMAGE_GUARDS_H
#define SHIRUDO_IMAGE_GUARDS_H

#include <shirudo/misc.h>

#include <stddef.h>
#include <stdint.h>

#include "identity.h"

#define SEAL_HOOK_COUNT 29
#define IMAGE_SEAL_HOOK_COUNT 2
#define MOUNT_HOOK_COUNT 6
#define OBSERVER_HOOK_COUNT 10
#define IMAGE_OBSERVER_HOOK_COUNT 4

struct image_guard {
	const char *prog;
	const char *pin;
};

enum gate_guard {
	GUARD_UNLINK,
	GUARD_SETXATTR,
	GUARD_REMOVEXATTR,
	GUARD_KEY_PERMISSION,
	GUARD_TPM_COMMAND,
	GUARD_BPF_MAP,
	GUARD_BPF_PROG,
	GUARD_PROG_LOAD,
	GUARD_BPF,
	GATE_HOOK_COUNT,
};

extern const struct image_guard
	shirudo_seal_guards[SEAL_HOOK_COUNT];
extern const struct image_guard
	shirudo_image_seal_guards[IMAGE_SEAL_HOOK_COUNT];
extern const struct image_guard
	shirudo_image_observer_guards[IMAGE_OBSERVER_HOOK_COUNT];
extern const struct image_guard
	shirudo_mount_guards[MOUNT_HOOK_COUNT];
extern const struct image_guard
	shirudo_observer_guards[OBSERVER_HOOK_COUNT];
extern const struct image_guard
	shirudo_gate_guards[GATE_HOOK_COUNT];

struct config_root_guard {
	int map_fd;
	int task_fd;
};

int config_root_begin(const __u8 root[32],
		      struct config_root_guard *guard);
/* The mapping of a program image is recorded with what it is allowed. */
int program_root_begin(const __u8 root[32], __u64 allow,
		       struct config_root_guard *guard);
int config_root_end(struct config_root_guard *guard);

/* A root the config lists as a program image, with what its name is allowed. */
struct program_root {
	__u8 root[32];
	__u64 allow;
};

/*
 * Make the n roots, at most IMAGE_PROGRAMS_MAX, the ones whose enforcing
 * mapping counts as a program image whoever made it, in place of the
 * roots recorded before.
 */
int program_roots_set(const struct program_root *roots, size_t n);

/* What the config grants the program at a path inside a listed image. */
struct program_grant {
	struct program_path path;
	__u64 permissions;
};

/*
 * Make the n grants the ones a program gets by its path, in place of the
 * grants recorded before.
 */
int program_grants_set(const struct program_grant *grants, size_t n);
int image_guards_ready(void);

#endif /* SHIRUDO_IMAGE_GUARDS_H */

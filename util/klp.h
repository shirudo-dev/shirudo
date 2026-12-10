/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A klp upatch on the target: the livepatch module built for the running
 * kernel, checked, loaded into the kernel and taken out of it again.
 */

#ifndef SHIRUDO_UTIL_KLP_H
#define SHIRUDO_UTIL_KLP_H

#include <stdbool.h>
#include <stddef.h>

#include "kmod.h"
#include "upatch.h"

#define KLP_SYSFS_DIR		"/sys/kernel/livepatch"

struct cert;

/* The livepatch module of a klp load built for the running kernel. */
struct klp_module {
	const void	*buf;
	size_t		len;
	struct kmod	kmod;
	char		name[KMOD_NAME_MAX + 1];
	char		release[UPATCH_KLP_RELEASE_MAX];
};

/*
 * The module of u for the kernel that runs: 0, -ENOENT when u has no
 * build for it, -EBADMSG for a module that is no signed livepatch module
 * with a name sysfs takes, or another -errno when the kernel's build ID
 * cannot be read.
 */
int klp_module_running(const struct upatch *u, struct klp_module *out);

/*
 * Whether one of the n certificates signed the module, which the kernel
 * checks again against its own keys: 0, or -EKEYREJECTED.
 */
int klp_module_signed_by(const struct klp_module *m, const struct cert *certs,
			 size_t n);

/* 1 when the livepatch named module is in the kernel, 0 when not. */
int klp_patch_present(const char *module);

/*
 * Load the module and wait for the kernel's transition to it: 0,
 * -ETIMEDOUT when the module is loaded but its transition goes on,
 * -EOPNOTSUPP when it does not replace the livepatches before it, which
 * leaves it taken out again, or the -errno of init_module().
 */
int klp_patch_load(const struct klp_module *m);

/*
 * Disable the livepatch named module, wait for the kernel's transition
 * back and remove the module: 0, also when it is not there, or -errno,
 * -ETIMEDOUT when the transition goes on.
 */
int klp_patch_remove(const char *module);

/*
 * Remove the module of a livepatch that a replacing one took the place
 * of: 0, also when it is gone, or -errno, -EBUSY while it still patches
 * or something still holds it after a few seconds.
 */
int klp_module_remove(const char *module);

/*
 * The livepatch module that the archive of the klp upatch name holds for
 * the running kernel, its name in module: 0, -ENOENT when name has no klp
 * archive or it no build for this kernel, or another -errno.
 */
int klp_upatch_module(const char *name, char module[KMOD_NAME_MAX + 1]);

/*
 * The payload of the klp archive of name: 0 when its livepatch is in the
 * kernel, KLP_DORMANT when the archive has no build for this kernel and
 * nothing to load on it, -ESTALE when its livepatch is not in the kernel,
 * -ENOENT when name has no klp archive, or another -errno when that
 * cannot be told.
 */
#define KLP_DORMANT	1
int klp_upatch_payload(const char *name,
		       __u8 payload[UPATCH_PAYLOAD_HASH_LEN]);

/*
 * cb for each klp upatch whose livepatch is in the kernel, by name, with
 * its payload; the first nonzero return of cb, or -errno.
 */
int klp_each_loaded(int (*cb)(const char *name,
			      const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
			      void *ctx),
		    void *ctx);

/*
 * Take the livepatch of the klp archive of name out of the kernel: 0,
 * also when it has none for this kernel, or the -errno of
 * klp_patch_remove().
 */
int klp_upatch_retire(const char *name);

/*
 * cb for each livepatch in the kernel that no klp upatch's archive names
 * as its module for this kernel: one loaded before init, or by a load
 * stopped before its archive. The number found, the first nonzero return
 * of cb, or -errno.
 */
int klp_unbacked(int (*cb)(const char *module, void *ctx), void *ctx);

#endif /* SHIRUDO_UTIL_KLP_H */

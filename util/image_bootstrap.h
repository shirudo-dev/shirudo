/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_IMAGE_BOOTSTRAP_H
#define SHIRUDO_IMAGE_BOOTSTRAP_H

#include <shirudo/misc.h>

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>

#include "keys.h"

/* The livepatch module signers a runtime may pin. */
#define KLP_SIGNERS_MAX	4

struct image_bootstrap {
	char runtime[PATH_MAX];
	char config[PATH_MAX];
	char certificates[KEYS_MAX][PATH_MAX];
	size_t n_certificates;
	/* The certificates livepatch modules must be signed by. */
	char klp_signers[KLP_SIGNERS_MAX][PATH_MAX];
	size_t n_klp_signers;
	__u8 runtime_root[32];
	__u32 pcr;
	bool have_root;
	bool have_pcr;
};

bool image_path_valid(const char *path);
/* Only the authenticated initrd may supply runtime.image and root_hash. */
int image_bootstrap_read(const char *path,
			 struct image_bootstrap *boot,
			 bool initial);
int image_bootstrap_read_fd(int fd,
			    struct image_bootstrap *boot,
			    bool initial);

#endif /* SHIRUDO_IMAGE_BOOTSTRAP_H */

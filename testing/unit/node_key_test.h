/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TEST_NODE_KEY_H
#define SHIRUDO_TEST_NODE_KEY_H

#include <stddef.h>

int __wrap_seal_open_sealed(const char *path);
int __real_read_fd(int fd, const char *label, size_t max, void *out,
		   size_t *len);
int __wrap_read_fd(int fd, const char *label, size_t max, void *out,
		   size_t *len);

#endif /* SHIRUDO_TEST_NODE_KEY_H */

/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TEST_XDP_H
#define SHIRUDO_TEST_XDP_H

#include <sys/socket.h>

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags);
ssize_t __real_recvmsg(int fd, struct msghdr *msg, int flags);

#endif /* SHIRUDO_TEST_XDP_H */

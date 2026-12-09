/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * One request to the kernel over netlink and its answers.
 */

#ifndef SHIRUDO_NETLINK_H
#define SHIRUDO_NETLINK_H

#include <stddef.h>
#include <sys/socket.h>

#include <linux/netlink.h>
#include <linux/types.h>

struct nl_request {
	struct nlmsghdr hdr;
	__u8 data[512];
};

typedef int (*nl_receive_fn)(const void *data, size_t len, void *ctx);

/*
 * Sends req and hands receive each answer behind its netlink header: the
 * one answer of a request, and every answer of a request with NLM_F_DUMP
 * until the kernel ends the dump, or until receive returns non-zero,
 * which is then the result. -EAGAIN for a dump that a change interrupted
 * or that the kernel cut short at an answer its buffers did not hold: the
 * caller starts it over. -ETIMEDOUT when the kernel does not answer
 * within 5 seconds.
 */
int netlink_exchange(int protocol, struct nl_request *req,
		     nl_receive_fn receive, void *ctx);

#endif /* SHIRUDO_NETLINK_H */

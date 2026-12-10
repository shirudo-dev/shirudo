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

/*
 * The payload of the first attribute of the type among the attributes in
 * the len bytes at attrs, with its length in payload_len. NULL when none
 * has the type before the bytes end or an attribute does not fit them.
 */
const __u8 *netlink_attr_first(const __u8 *attrs, size_t len, __u16 type,
			       size_t *payload_len);

/*
 * The netlink socket of the protocol that systemd passed this process for
 * a socket unit, as sd_listen_fds(3) describes: descriptor 3, close-on-exec
 * from here on, and with NETLINK_NO_ENOBUFS set, so that a queue that
 * overflows later is no error on it. -ENOENT when the environment names no
 * descriptor for this process or more than one, -ENOTSOCK when the
 * descriptor is not such a socket, or another negative errno.
 */
int netlink_activation_socket(int protocol);

/*
 * Drops what is queued on the socket, then waits and drops until nothing
 * arrived for quiet_ms or max_ms passed since the call, and does not wait
 * at all when nothing was queued at the call. Returns how many datagrams
 * it dropped, an overflow, which the kernel reports once as ENOBUFS,
 * counted as one, or a negative errno when the socket cannot be read.
 * Works on a blocking socket too.
 */
int netlink_drain(int fd, int quiet_ms, int max_ms);

#endif /* SHIRUDO_NETLINK_H */

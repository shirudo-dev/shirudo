/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A kernel for the netlink sockets a case opens: it answers with the
 * datagrams the case queued and keeps the last request.
 */

#ifndef SHIRUDO_TEST_NETLINK_H
#define SHIRUDO_TEST_NETLINK_H

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include <linux/netlink.h>
#include <linux/types.h>

#include "unit.h"

#define FAKE_DATAGRAMS_MAX	64

struct fake_datagram {
	__u8	*data;
	size_t	len;
	__u32	sender;
};

static struct {
	struct fake_datagram	queue[FAKE_DATAGRAMS_MAX];
	__u32			queued;
	__u32			taken;
	int			fd;
	int			protocol;
	__u32			sockets;
	__u8			request[1024];
	size_t			request_len;
} fake_kernel = { .fd = -1 };

int __wrap_socket(int domain, int type, int protocol);
int __real_socket(int domain, int type, int protocol);
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
		      const struct sockaddr *addr, socklen_t addr_len);
ssize_t __real_sendto(int fd, const void *buf, size_t len, int flags,
		      const struct sockaddr *addr, socklen_t addr_len);
ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags);
ssize_t __real_recv(int fd, void *buf, size_t len, int flags);
ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags);
ssize_t __real_recvmsg(int fd, struct msghdr *msg, int flags);

/* One datagram of len bytes, as a socket of port sender sent it. */
static inline void fake_datagram_from(__u32 sender, const void *data,
				      size_t len)
{
	struct fake_datagram *d;

	if (fake_kernel.queued == FAKE_DATAGRAMS_MAX)
		abort();
	d = &fake_kernel.queue[fake_kernel.queued++];
	d->data = malloc(len ? len : 1);
	if (!d->data)
		abort();
	memcpy(d->data, data, len);
	d->len = len;
	d->sender = sender;
}

static inline void fake_datagram(const void *data, size_t len)
{
	fake_datagram_from(0, data, len);
}

/* A message of the sequence number netlink_exchange() sends, alone in a datagram. */
static inline void fake_message(__u16 type, __u16 flags, const void *payload,
				size_t len)
{
	struct nlmsghdr hdr = {
		.nlmsg_len = (__u32)NLMSG_LENGTH(len),
		.nlmsg_type = type,
		.nlmsg_flags = flags,
		.nlmsg_seq = 1,
	};
	__u8 *buf = calloc(1, NLMSG_SPACE(len));

	if (!buf)
		abort();
	memcpy(buf, &hdr, sizeof(hdr));
	if (len)
		memcpy(buf + NLMSG_HDRLEN, payload, len);
	fake_datagram(buf, NLMSG_SPACE(len));
	free(buf);
}

static inline void fake_done(int status)
{
	fake_message(NLMSG_DONE, NLM_F_MULTI, &status, sizeof(status));
}

int __wrap_socket(int domain, int type, int protocol)
{
	if (domain != AF_NETLINK)
		return __real_socket(domain, type, protocol);
	fake_kernel.fd = __real_socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	fake_kernel.protocol = protocol;
	fake_kernel.sockets++;
	return fake_kernel.fd;
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
		      const struct sockaddr *addr, socklen_t addr_len)
{
	if (fd != fake_kernel.fd)
		return __real_sendto(fd, buf, len, flags, addr, addr_len);
	if (len > sizeof(fake_kernel.request)) {
		errno = EMSGSIZE;
		return -1;
	}
	memcpy(fake_kernel.request, buf, len);
	fake_kernel.request_len = len;
	return (ssize_t)len;
}

/* A kernel with nothing left to say is one that ran into SO_RCVTIMEO. */
static inline struct fake_datagram *fake_next(void)
{
	if (fake_kernel.taken == fake_kernel.queued) {
		errno = EAGAIN;
		return NULL;
	}
	return &fake_kernel.queue[fake_kernel.taken];
}

ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags)
{
	struct fake_datagram *d;

	if (fd != fake_kernel.fd)
		return __real_recv(fd, buf, len, flags);
	d = fake_next();
	if (!d)
		return -1;
	if (flags != (MSG_PEEK | MSG_TRUNC) || len)
		abort();
	return (ssize_t)d->len;
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
	struct sockaddr_nl sender = { .nl_family = AF_NETLINK };
	struct fake_datagram *d;
	size_t n;

	if (fd != fake_kernel.fd)
		return __real_recvmsg(fd, msg, flags);
	d = fake_next();
	if (!d)
		return -1;
	fake_kernel.taken++;
	sender.nl_pid = d->sender;
	memcpy(msg->msg_name, &sender, sizeof(sender));
	msg->msg_namelen = sizeof(sender);
	n = d->len;
	msg->msg_flags = 0;
	if (n > msg->msg_iov[0].iov_len) {
		n = msg->msg_iov[0].iov_len;
		msg->msg_flags = MSG_TRUNC;
	}
	memcpy(msg->msg_iov[0].iov_base, d->data, n);
	return (ssize_t)n;
}

#endif /* SHIRUDO_TEST_NETLINK_H */

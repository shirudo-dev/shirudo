// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "malloc.h"
#include "netlink.h"

#define NETLINK_BUFFER_SIZE 65536U
#define NETLINK_DATAGRAM_MAX (1U << 20)

/* EAGAIN is SO_RCVTIMEO, not a dump to start again. */
static int receive_errno(void)
{
	return errno == EAGAIN ? -ETIMEDOUT : -errno;
}

/*
 * The kernel makes a datagram as large as its largest answer, and the 496
 * alternative names a device may carry take 64 KiB alone. A datagram cut
 * short is lost, so the room is made before the read.
 */
static int datagram_room(int fd, __u8 **buf, size_t *cap)
{
	ssize_t pending = recv(fd, NULL, 0, MSG_PEEK | MSG_TRUNC);
	__u8 *grown;

	if (pending < 0)
		return receive_errno();
	if ((size_t)pending <= *cap)
		return 0;
	if ((size_t)pending > NETLINK_DATAGRAM_MAX)
		return -EMSGSIZE;
	grown = xmalloc((size_t)pending);
	if (!grown)
		return -ENOMEM;
	xfree(*buf, *cap);
	*buf = grown;
	*cap = (size_t)pending;
	return 0;
}

/*
 * The kernel sizes the buffers of a dump when the dump starts, and ends
 * it with -EMSGSIZE at an answer that outgrew them since (carried patch
 * 0025). It sizes the next dump for that answer.
 */
static int dump_status(int err)
{
	if (err > 0)
		return -EBADMSG;
	return err == -EMSGSIZE ? -EAGAIN : err;
}

int netlink_exchange(int protocol, struct nl_request *req,
		     nl_receive_fn receive, void *ctx)
{
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	bool dump = (req->hdr.nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP;
	struct timeval timeout = { .tv_sec = 5 };
	size_t cap = NETLINK_BUFFER_SIZE;
	__u8 *buf = NULL;
	int fd, ret;

	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
	if (fd < 0)
		return -errno;
	ret = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
	if (ret) {
		ret = -errno;
		goto out;
	}
	buf = xmalloc(cap);
	if (!buf) {
		ret = -ENOMEM;
		goto out;
	}
	req->hdr.nlmsg_seq = 1;
	if (sendto(fd, req, req->hdr.nlmsg_len, 0,
		   (const struct sockaddr *)&kernel, sizeof(kernel)) < 0) {
		ret = -errno;
		goto out;
	}
	for (;;) {
		struct sockaddr_nl sender = {};
		struct iovec iov;
		struct msghdr msg = {
			.msg_name = &sender,
			.msg_namelen = sizeof(sender),
			.msg_iov = &iov,
			.msg_iovlen = 1,
		};
		const __u8 *cursor;
		ssize_t n;

		ret = datagram_room(fd, &buf, &cap);
		if (ret)
			goto out;
		iov = (struct iovec){ .iov_base = buf, .iov_len = cap };
		cursor = buf;
		n = recvmsg(fd, &msg, 0);
		if (n < 0) {
			ret = receive_errno();
			goto out;
		}
		if (!n || msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC) ||
		    msg.msg_namelen != sizeof(sender) || sender.nl_pid ||
		    sender.nl_family != AF_NETLINK) {
			ret = -EBADMSG;
			goto out;
		}
		while (n) {
			const struct nlmsghdr *hdr = (const void *)cursor;
			size_t len, step;

			ret = -EBADMSG;
			if ((size_t)n < sizeof(*hdr) ||
			    hdr->nlmsg_len < sizeof(*hdr) || hdr->nlmsg_len > (__u32)n)
				goto out;
			step = NLMSG_ALIGN(hdr->nlmsg_len);
			if (step > (size_t)n || hdr->nlmsg_seq != 1)
				goto out;
			if (hdr->nlmsg_flags & NLM_F_DUMP_INTR) {
				ret = -EAGAIN;
				goto out;
			}
			len = hdr->nlmsg_len - sizeof(*hdr);
			if (hdr->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr err;

				if (len < sizeof(err))
					goto out;
				memcpy(&err, cursor + sizeof(*hdr), sizeof(err));
				ret = err.error <= 0 ? err.error : -EBADMSG;
				goto out;
			}
			if (hdr->nlmsg_type == NLMSG_DONE) {
				int err = 0;

				if (len && len < sizeof(err))
					goto out;
				if (len)
					memcpy(&err, cursor + sizeof(*hdr), sizeof(err));
				ret = dump_status(err);
				goto out;
			}
			ret = receive(cursor + sizeof(*hdr), len, ctx);
			if (ret || !dump)
				goto out;
			cursor += step;
			n -= (ssize_t)step;
		}
	}
out:
	xfree(buf, cap);
	close(fd);
	return ret;
}

const __u8 *netlink_attr_first(const __u8 *attrs, size_t len, __u16 type,
			       size_t *payload_len)
{
	size_t off = 0;

	while (len - off >= NLA_HDRLEN) {
		struct nlattr attr;
		size_t step;

		memcpy(&attr, attrs + off, sizeof(attr));
		if (attr.nla_len < NLA_HDRLEN || attr.nla_len > len - off)
			return NULL;
		if ((attr.nla_type & NLA_TYPE_MASK) == type) {
			*payload_len = attr.nla_len - NLA_HDRLEN;
			return attrs + off + NLA_HDRLEN;
		}
		step = NLA_ALIGN(attr.nla_len);
		if (step > len - off)
			return NULL;
		off += step;
	}
	return NULL;
}

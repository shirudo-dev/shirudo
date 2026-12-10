/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Requests that make, move and remove a network device of the caller's
 * namespace, for the helpers that test against devices of their own.
 */

#ifndef SHIRUDO_TEST_NETDEV_H
#define SHIRUDO_TEST_NETDEV_H

#include <string.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>

#include "netlink.h"

static inline void link_request(struct nl_request *req, __u16 type,
				__u16 flags, __u32 ifindex)
{
	struct ifinfomsg ifi = { .ifi_index = (int)ifindex };

	*req = (struct nl_request){};
	req->hdr.nlmsg_type = type;
	req->hdr.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
	req->hdr.nlmsg_len = NLMSG_LENGTH(sizeof(ifi));
	memcpy(req->data, &ifi, sizeof(ifi));
}

static inline struct rtattr *attr_put(struct nl_request *req, __u16 type,
				      const void *data, size_t len)
{
	struct rtattr *attr;

	attr = (void *)((__u8 *)req + NLMSG_ALIGN(req->hdr.nlmsg_len));
	attr->rta_type = type;
	attr->rta_len = (__u16)RTA_LENGTH(len);
	if (len)
		memcpy(RTA_DATA(attr), data, len);
	req->hdr.nlmsg_len = NLMSG_ALIGN(req->hdr.nlmsg_len) +
			     RTA_ALIGN(attr->rta_len);
	return attr;
}

static inline int no_answer(const void *data, size_t len, void *ctx)
{
	return 0;
}

/* A dummy device of this namespace, with the index when one is given. */
static inline int dummy_add(const char *name, __u32 ifindex)
{
	static const char kind[] = "dummy";
	struct rtattr *info;
	struct nl_request req;

	link_request(&req, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, ifindex);
	attr_put(&req, IFLA_IFNAME, name, strlen(name) + 1);
	info = attr_put(&req, IFLA_LINKINFO, NULL, 0);
	attr_put(&req, IFLA_INFO_KIND, kind, sizeof(kind) - 1);
	info->rta_len = (__u16)((__u8 *)&req + req.hdr.nlmsg_len - (__u8 *)info);
	return netlink_exchange(NETLINK_ROUTE, &req, no_answer, NULL);
}

static inline int device_move(__u32 ifindex, int netns)
{
	struct nl_request req;
	__u32 fd = (__u32)netns;

	link_request(&req, RTM_NEWLINK, 0, ifindex);
	attr_put(&req, IFLA_NET_NS_FD, &fd, sizeof(fd));
	return netlink_exchange(NETLINK_ROUTE, &req, no_answer, NULL);
}

static inline int device_del(__u32 ifindex)
{
	struct nl_request req;

	link_request(&req, RTM_DELLINK, 0, ifindex);
	return netlink_exchange(NETLINK_ROUTE, &req, no_answer, NULL);
}

#endif /* SHIRUDO_TEST_NETDEV_H */

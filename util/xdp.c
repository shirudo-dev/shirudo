// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <limits.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <linux/genetlink.h>
#include <linux/netdev.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "netlink.h"
#include "xdp.h"

static int attr_find(const void *data, size_t len, __u16 type,
		     const struct nlattr **out)
{
	const __u8 *cursor = data;

	*out = NULL;
	while (len) {
		const struct nlattr *attr = (const void *)cursor;
		size_t step;

		if (len < NLA_HDRLEN || attr->nla_len < NLA_HDRLEN ||
		    attr->nla_len > len)
			return -EINVAL;
		step = NLA_ALIGN(attr->nla_len);
		if (step > len)
			return -EINVAL;
		if ((attr->nla_type & NLA_TYPE_MASK) == type) {
			if (*out)
				return -EINVAL;
			*out = attr;
		}
		cursor += step;
		len -= step;
	}
	return 0;
}

static int attr_string(const void *data, size_t len, __u16 type,
		       char *out, size_t cap)
{
	const struct nlattr *attr;
	const char *value;
	size_t size;
	int ret;

	ret = attr_find(data, len, type, &attr);
	if (ret || !attr)
		return ret;
	size = attr->nla_len - NLA_HDRLEN;
	value = (const char *)attr + NLA_HDRLEN;
	if (!size || size > cap || value[size - 1])
		return -EINVAL;
	return span_to_str(out, cap, value, size - 1);
}

static int attr_number(const void *data, size_t len, __u16 type,
		       void *out, size_t size, bool *present)
{
	const struct nlattr *attr;
	int ret;

	ret = attr_find(data, len, type, &attr);
	if (ret || !attr)
		return ret;
	if (attr->nla_len != NLA_HDRLEN + size)
		return -EINVAL;
	memcpy(out, (const __u8 *)attr + NLA_HDRLEN, size);
	if (present)
		*present = true;
	return 0;
}

static int attr_put(struct nl_request *req, __u16 type,
		    const void *data, size_t len)
{
	size_t size = size_add(NLA_HDRLEN, len);
	size_t end = size_add(req->hdr.nlmsg_len, NLA_ALIGN(size));
	struct nlattr *attr;

	if (end > sizeof(*req))
		return -E2BIG;
	attr = (void *)((__u8 *)req + req->hdr.nlmsg_len);
	attr->nla_type = type;
	attr->nla_len = (__u16)size;
	memcpy((__u8 *)attr + NLA_HDRLEN, data, len);
	req->hdr.nlmsg_len = (__u32)end;
	return 0;
}

static int xdp_ids_parse(const struct nlattr *xdp, struct xdp_device *out)
{
	const __u8 *attrs = (const __u8 *)xdp + NLA_HDRLEN;
	size_t len = xdp->nla_len - NLA_HDRLEN;
	__u32 skb = 0, hw = 0;
	int ret;

	ret = attr_number(attrs, len, IFLA_XDP_DRV_PROG_ID, &out->xdp_drv_id,
			  sizeof(out->xdp_drv_id), NULL);
	if (!ret)
		ret = attr_number(attrs, len, IFLA_XDP_SKB_PROG_ID, &skb,
				  sizeof(skb), NULL);
	if (!ret)
		ret = attr_number(attrs, len, IFLA_XDP_HW_PROG_ID, &hw,
				  sizeof(hw), NULL);
	out->xdp_other_id = skb ? skb : hw;
	return ret;
}

int xdp_device_parse(const void *data, size_t len, struct xdp_device *out)
{
	const struct nlattr *xdp;
	struct ifinfomsg info;
	const __u8 *attrs;
	int ret;

	memset(out, 0, sizeof(*out));
	if (len < sizeof(info))
		return -EINVAL;
	memcpy(&info, data, sizeof(info));
	if (info.ifi_index <= 0)
		return -EINVAL;
	out->ifindex = (__u32)info.ifi_index;
	attrs = (const __u8 *)data + sizeof(info);
	len -= sizeof(info);
	ret = attr_string(attrs, len, IFLA_IFNAME, out->name, sizeof(out->name));
	if (ret || !out->name[0])
		return ret ? ret : -EINVAL;
	ret = attr_find(attrs, len, IFLA_XDP, &xdp);
	if (!ret && xdp)
		ret = xdp_ids_parse(xdp, out);
	return ret;
}

__u32 xdp_device_attached(const struct xdp_device *dev)
{
	return dev->xdp_drv_id ? dev->xdp_drv_id : dev->xdp_other_id;
}

static int receive_family(const void *data, size_t len, void *ctx)
{
	if (len < GENL_HDRLEN)
		return -EINVAL;
	return attr_number((const __u8 *)data + GENL_HDRLEN, len - GENL_HDRLEN,
			   CTRL_ATTR_FAMILY_ID, ctx, sizeof(__u16), NULL);
}

static __u16 netdev_family;

/*
 * A family keeps its id while it is registered, and netdev is built in,
 * so one lookup serves every attach of a run.
 */
static int genl_family(const char *name, __u16 *cached, __u16 *id)
{
	struct nl_request req = {
		.hdr.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN),
		.hdr.nlmsg_type = GENL_ID_CTRL,
		.hdr.nlmsg_flags = NLM_F_REQUEST,
	};
	struct genlmsghdr genl = { .cmd = CTRL_CMD_GETFAMILY, .version = 1 };
	int ret;

	if (*cached) {
		*id = *cached;
		return 0;
	}
	memcpy(req.data, &genl, sizeof(genl));
	ret = attr_put(&req, CTRL_ATTR_FAMILY_NAME, name, strlen(name) + 1);
	if (!ret)
		ret = netlink_exchange(NETLINK_GENERIC, &req, receive_family, id);
	if (!ret)
		*cached = *id;
	return ret;
}

int xdp_features_parse(const void *data, size_t len, __u64 *features)
{
	bool present = false;
	int ret;

	if (len < GENL_HDRLEN)
		return -EINVAL;
	ret = attr_number((const __u8 *)data + GENL_HDRLEN, len - GENL_HDRLEN,
			  NETDEV_A_DEV_XDP_FEATURES, features,
			  sizeof(*features), &present);
	return ret ? ret : present ? 0 : -EINVAL;
}

static int receive_features(const void *data, size_t len, void *ctx)
{
	return xdp_features_parse(data, len, ctx);
}

int xdp_device_features(__u32 ifindex, __u64 *features)
{
	struct nl_request req = {
		.hdr.nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN),
		.hdr.nlmsg_flags = NLM_F_REQUEST,
	};
	struct genlmsghdr genl = {
		.cmd = NETDEV_CMD_DEV_GET,
		.version = NETDEV_FAMILY_VERSION,
	};
	__u16 family = 0;
	int ret;

	/* -ENOENT would read as a missing attach target and be skipped. */
	ret = genl_family(NETDEV_FAMILY_NAME, &netdev_family, &family);
	if (ret == -ENOENT)
		return -EOPNOTSUPP;
	if (ret || !family)
		return ret ? ret : -EINVAL;
	req.hdr.nlmsg_type = family;
	memcpy(req.data, &genl, sizeof(genl));
	ret = attr_put(&req, NETDEV_A_DEV_IFINDEX, &ifindex, sizeof(ifindex));
	return ret ? ret : netlink_exchange(NETLINK_GENERIC, &req,
					    receive_features, features);
}

bool xdp_multibuf_refused(__u64 features)
{
	return (features & NETDEV_XDP_ACT_BASIC) &&
	       !(features & NETDEV_XDP_ACT_RX_SG);
}

bool xdp_attach_unsupported(int err, __u64 features)
{
	return err == -EOPNOTSUPP && !(features & NETDEV_XDP_ACT_BASIC);
}

bool xdp_driver_refused(int err)
{
	return err == -EOPNOTSUPP || err == -EINVAL || err == -ENOSPC ||
	       err == -ERANGE;
}

const char *xdp_attach_strerror(int err)
{
	switch (err) {
	case XDP_ERR_NO_NATIVE:
		return "the driver has no native XDP";
	case XDP_ERR_NO_MULTIBUF:
		return "the device does not report multi-buffer XDP support";
	case XDP_ERR_DRIVER_SETTINGS:
		return "the driver refuses XDP in its current settings";
	case XDP_ERR_OCCUPIED:
		return "the device runs another XDP program";
	case XDP_ERR_LINK_SCOPE:
		return "the link is not on the device it was made for";
	default:
		return strerror(-err);
	}
}

int xdp_attach_errno(int err)
{
	switch (err) {
	case XDP_ERR_NO_NATIVE:
		return -EOPNOTSUPP;
	case XDP_ERR_NO_MULTIBUF:
		return -EMEDIUMTYPE;
	case XDP_ERR_DRIVER_SETTINGS:
		return -ENOPROTOOPT;
	case XDP_ERR_OCCUPIED:
		return -EBUSY;
	case XDP_ERR_LINK_SCOPE:
		return -EREMOTE;
	default:
		return err;
	}
}

int xdp_link_place(__u32 ifindex, __u32 prog_id, struct xdp_device *dev)
{
	int ret;

	if (!ifindex)
		return LINK_GONE;
	ret = xdp_device_read(ifindex, dev);
	if (ret == -ENODEV)
		return LINK_AWAY;
	if (ret)
		return ret;
	return dev->xdp_drv_id == prog_id ? LINK_HERE : LINK_AWAY;
}

int xdp_refusal_shown(__u32 attached, int features_err, __u64 features)
{
	if (attached)
		return XDP_ERR_OCCUPIED;
	if (features_err)
		return 0;
	if (!(features & NETDEV_XDP_ACT_BASIC))
		return XDP_ERR_NO_NATIVE;
	if (xdp_multibuf_refused(features))
		return XDP_ERR_NO_MULTIBUF;
	return 0;
}

const char *xdp_uncovered_reason(__u32 attached, int features_err,
				 __u64 features)
{
	switch (xdp_refusal_shown(attached, features_err, features)) {
	case XDP_ERR_OCCUPIED:
		return "another XDP program attached";
	case XDP_ERR_NO_NATIVE:
		return "no native XDP";
	case XDP_ERR_NO_MULTIBUF:
		return "no multi-buffer XDP";
	default:
		return "not attached";
	}
}

/* The initial network namespace's cookie, NET_NS_INIT_ID in linux/nsfs.h. */
#define NET_NS_INIT_COOKIE	7ULL

#ifndef SO_NETNS_COOKIE
#define SO_NETNS_COOKIE		71
#endif

int netns_initial(void)
{
	socklen_t len = sizeof(__u64);
	__u64 cookie = 0;
	int fd, ret;

	fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	ret = getsockopt(fd, SOL_SOCKET, SO_NETNS_COOKIE, &cookie, &len) ?
	     -errno : 0;
	close(fd);
	if (ret)
		return ret;
	return cookie == NET_NS_INIT_COOKIE ? 0 : -EXDEV;
}

bool xdp_attach_refused(int err)
{
	return err == XDP_ERR_NO_NATIVE || err == XDP_ERR_NO_MULTIBUF ||
	       err == XDP_ERR_DRIVER_SETTINGS || err == XDP_ERR_OCCUPIED;
}

bool xdp_attach_device_gone(int err, __u32 ifindex)
{
	struct xdp_device dev;

	if (!err || err == -EACCES || err == -EPERM ||
	    err == XDP_ERR_LINK_SCOPE || err == XDP_ERR_OCCUPIED)
		return false;
	return err == -ENODEV || xdp_device_read(ifindex, &dev) == -ENODEV;
}

struct one_device {
	struct xdp_device	*dev;
	__u32			answers;
};

static int receive_one_device(const void *data, size_t len, void *ctx)
{
	struct one_device *one = ctx;

	if (one->answers++)
		return -EBADMSG;
	return xdp_device_parse(data, len, one->dev);
}

int xdp_device_read(__u32 ifindex, struct xdp_device *out)
{
	struct nl_request req = {
		.hdr.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
		.hdr.nlmsg_type = RTM_GETLINK,
		.hdr.nlmsg_flags = NLM_F_REQUEST,
	};
	struct ifinfomsg info = { .ifi_index = (int)ifindex };
	struct one_device one = { .dev = out };
	int ret;

	memset(out, 0, sizeof(*out));
	if (!ifindex || ifindex > INT_MAX)
		return -ENODEV;
	memcpy(req.data, &info, sizeof(info));
	ret = netlink_exchange(NETLINK_ROUTE, &req, receive_one_device, &one);
	if (ret)
		return ret;
	return one.answers == 1 && out->ifindex == ifindex ? 0 : -ENODEV;
}

// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <net/if.h>
#include <sched.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/devlink.h>
#include <linux/genetlink.h>
#include <linux/netdev.h>
#include <linux/rtnetlink.h>

#include <shirudo/upatch.h>

#include "unit.h"
#include "malloc.h"
#include "xdp.h"
#include "xdp_test.h"

/* How many datagrams still to hand over as a dump the kernel cut short. */
static __u32 dumps_to_cut;

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags)
{
	struct nlmsghdr done = {
		.nlmsg_len = NLMSG_LENGTH(sizeof(int)),
		.nlmsg_type = NLMSG_DONE,
		.nlmsg_flags = NLM_F_MULTI,
		.nlmsg_seq = 1,
	};
	ssize_t n = __real_recvmsg(fd, msg, flags);
	int status = -EMSGSIZE;
	__u8 *buf;

	if (!dumps_to_cut || n < (ssize_t)done.nlmsg_len)
		return n;
	dumps_to_cut--;
	buf = msg->msg_iov[0].iov_base;
	memcpy(buf, &done, sizeof(done));
	memcpy(buf + NLMSG_HDRLEN, &status, sizeof(status));
	return (ssize_t)done.nlmsg_len;
}

static void classes_are_exclusive(void)
{
	struct xdp_device dev = {};

	EXPECT_UEQ(xdp_device_class(&dev), UPATCH_XDP_UNKNOWN);
	memcpy(dev.kind, "veth", sizeof("veth"));
	EXPECT_UEQ(xdp_device_class(&dev), UPATCH_XDP_VIRTUAL);
	memcpy(dev.parent_bus, "pci", sizeof("pci"));
	EXPECT_UEQ(xdp_device_class(&dev), UPATCH_XDP_NETWORK);
	dev.devlink_port = true;
	dev.port_flavour = DEVLINK_PORT_FLAVOUR_PCI_VF;
	EXPECT_UEQ(xdp_device_class(&dev), UPATCH_XDP_VIRTUAL);
	dev.port_flavour = DEVLINK_PORT_FLAVOUR_PHYSICAL;
	EXPECT_UEQ(xdp_device_class(&dev), UPATCH_XDP_NETWORK);
	dev.port_flavour = 65535;
	EXPECT_UEQ(xdp_device_class(&dev), UPATCH_XDP_UNKNOWN);
	memcpy(dev.driver, "virtio_net", sizeof("virtio_net"));
	EXPECT_UEQ(xdp_device_class(&dev), UPATCH_XDP_VM);
	dev.flags = IFF_LOOPBACK;
	EXPECT_UEQ(xdp_device_class(&dev), 0);
	EXPECT_FALSE(xdp_device_selected(&dev, 1, 0, UPATCH_XDP_ALL));
}

static void netdevsim_is_virtual_whatever_its_port_says(void)
{
	struct xdp_device dev = {};

	memcpy(dev.driver, "netdevsim", sizeof("netdevsim"));
	memcpy(dev.parent_bus, "netdevsim", sizeof("netdevsim"));
	EXPECT_UEQ(xdp_device_class(&dev), UPATCH_XDP_VIRTUAL);
	dev.devlink_port = true;
	dev.port_flavour = DEVLINK_PORT_FLAVOUR_PHYSICAL;
	EXPECT_UEQ(xdp_device_class(&dev), UPATCH_XDP_VIRTUAL);
}

static void xen_netback_is_virtual_though_named_vif(void)
{
	struct xdp_device dev = {};

	memcpy(dev.driver, "vif", sizeof("vif"));
	memcpy(dev.parent_bus, "xen", sizeof("xen"));
	EXPECT_UEQ(xdp_device_class(&dev), UPATCH_XDP_VM);
	memcpy(dev.parent_bus, "xen-backend", sizeof("xen-backend"));
	EXPECT_UEQ(xdp_device_class(&dev), UPATCH_XDP_VIRTUAL);
}

static void veth_peers_are_namespace_aware(void)
{
	struct xdp_device devs[4] = {};
	size_t i;

	for (i = 0; i < 4; i++) {
		memcpy(devs[i].kind, "veth", sizeof("veth"));
		devs[i].ifindex = (__u32)i + 10;
	}
	devs[0].peer_ifindex = 11;
	devs[1].peer_ifindex = 10;
	EXPECT_TRUE(xdp_device_selected(devs, 4, 0, UPATCH_XDP_VIRTUAL));
	EXPECT_FALSE(xdp_device_selected(devs, 4, 1, UPATCH_XDP_ALL));
	EXPECT_FALSE(xdp_device_selected(devs, 4, 0, UPATCH_XDP_UNKNOWN));
	devs[2].peer_ifindex = 13;
	devs[3].peer_ifindex = 12;
	devs[2].peer_other_netns = true;
	devs[3].peer_other_netns = true;
	EXPECT_TRUE(xdp_device_selected(devs, 4, 2, UPATCH_XDP_VIRTUAL));
	EXPECT_TRUE(xdp_device_selected(devs, 4, 3, UPATCH_XDP_VIRTUAL));
	devs[0].peer_other_netns = true;
	devs[1].peer_other_netns = true;
	EXPECT_TRUE(xdp_device_selected(devs, 4, 0, UPATCH_XDP_VIRTUAL));
	EXPECT_TRUE(xdp_device_selected(devs, 4, 1, UPATCH_XDP_VIRTUAL));
}

static void veth_without_a_peer_is_not_selected(void)
{
	struct xdp_device devs[2] = {};

	memcpy(devs[0].kind, "veth", sizeof("veth"));
	memcpy(devs[1].kind, "veth", sizeof("veth"));
	devs[0].ifindex = 10;
	devs[0].peer_ifindex = 99;
	devs[1].ifindex = 11;
	devs[1].peer_ifindex = 11;
	EXPECT_FALSE(xdp_device_selected(devs, 2, 0, UPATCH_XDP_ALL));
	EXPECT_FALSE(xdp_device_selected(devs, 2, 1, UPATCH_XDP_ALL));
}

static void unresolved_devices_sit_out(void)
{
	struct xdp_device devs[3] = {};
	size_t i;

	for (i = 0; i < 3; i++) {
		memcpy(devs[i].kind, "veth", sizeof("veth"));
		devs[i].ifindex = (__u32)i + 10;
	}
	devs[0].peer_ifindex = 11;
	devs[1].peer_ifindex = 10;
	devs[2].peer_ifindex = 7;
	devs[2].peer_other_netns = true;
	devs[1].unresolved = true;
	EXPECT_FALSE(xdp_device_selected(devs, 3, 0, UPATCH_XDP_ALL));
	EXPECT_FALSE(xdp_device_selected(devs, 3, 1, UPATCH_XDP_ALL));
	EXPECT_TRUE(xdp_device_selected(devs, 3, 2, UPATCH_XDP_ALL));
	devs[2].unresolved = true;
	EXPECT_FALSE(xdp_device_selected(devs, 3, 2, UPATCH_XDP_ALL));
}

static void a_device_is_found_by_its_ifindex(void)
{
	struct xdp_device devs[3] = {};

	devs[0].ifindex = 7;
	devs[1].ifindex = 3;
	devs[2].ifindex = 9;
	EXPECT_TRUE(xdp_device_find(devs, 3, 3) == &devs[1]);
	EXPECT_TRUE(xdp_device_find(devs, 3, 9) == &devs[2]);
	EXPECT_TRUE(!xdp_device_find(devs, 3, 4));
	EXPECT_TRUE(!xdp_device_find(devs, 2, 9));
	EXPECT_TRUE(!xdp_device_find(NULL, 0, 7));
}

static void reconcile_never_touches_another_program(void)
{
	EXPECT_EQ(xdp_reconcile_action(false, 0, 7), XDP_RECONCILE_NONE);
	EXPECT_EQ(xdp_reconcile_action(false, 7, 7), XDP_RECONCILE_NONE);
	EXPECT_EQ(xdp_reconcile_action(false, 9, 7), XDP_RECONCILE_NONE);
	EXPECT_EQ(xdp_reconcile_action(true, 0, 7), XDP_RECONCILE_ATTACH);
	EXPECT_EQ(xdp_reconcile_action(true, 7, 7), XDP_RECONCILE_COVERED);
	EXPECT_EQ(xdp_reconcile_action(true, 9, 7), XDP_RECONCILE_OCCUPIED);
}

static void a_refusal_is_the_kernels_answer_about_the_device(void)
{
	static const int refusals[] = {
		XDP_ERR_NO_NATIVE, XDP_ERR_NO_MULTIBUF, XDP_ERR_DRIVER_SETTINGS,
		XDP_ERR_OCCUPIED,
	};
	static const int others[] = {
		0, XDP_ERR_LINK_SCOPE, -EACCES, -EPERM, -EINVAL, -ENOMEM,
		-ENODEV, -EBUSY, -EEXIST, -EOPNOTSUPP, -ENAMETOOLONG,
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(refusals); i++)
		EXPECT_TRUE(xdp_attach_refused(refusals[i]));
	for (i = 0; i < ARRAY_SIZE(others); i++)
		EXPECT_FALSE(xdp_attach_refused(others[i]));
}

static void a_failed_attach_asks_whether_the_device_is_gone(void)
{
	static const int never[] = {
		0, -EACCES, -EPERM, XDP_ERR_LINK_SCOPE, XDP_ERR_OCCUPIED,
	};
	static const int asked[] = {
		-EINVAL, -ENOSPC, -ERANGE, -EMEDIUMTYPE, XDP_ERR_NO_NATIVE,
		XDP_ERR_NO_MULTIBUF, XDP_ERR_DRIVER_SETTINGS,
	};
	/* No device has this index, so the kernel answers ENODEV. */
	const __u32 gone = 0x7ffffff0;
	__u32 lo = if_nametoindex("lo");
	struct xdp_device dev;
	size_t i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(never); i++)
		EXPECT_FALSE(xdp_attach_device_gone(never[i], gone));
	if (!lo)
		unit_skip("no loopback device");
	ret = xdp_device_read(lo, &dev);
	if (ret == -EPERM || ret == -EACCES || ret == -EAFNOSUPPORT)
		unit_skip("kernel network discovery unavailable");
	ASSERT_EQ(ret, 0);
	EXPECT_UEQ(dev.ifindex, lo);
	EXPECT_STREQ(dev.name, "lo");
	EXPECT_TRUE(dev.flags & IFF_LOOPBACK);
	EXPECT_TRUE(xdp_attach_device_gone(-ENODEV, lo));
	for (i = 0; i < ARRAY_SIZE(asked); i++) {
		EXPECT_TRUE(xdp_attach_device_gone(asked[i], gone));
		EXPECT_FALSE(xdp_attach_device_gone(asked[i], lo));
	}
}

static void no_device_is_read_for_an_index_none_has(void)
{
	struct xdp_device dev = { .ifindex = 9 };
	int ret;

	EXPECT_EQ(xdp_device_read(0, &dev), -ENODEV);
	EXPECT_UEQ(dev.ifindex, 0);
	EXPECT_EQ(xdp_device_read(0x80000000u, &dev), -ENODEV);
	ret = xdp_device_read(0x7ffffff0, &dev);
	if (ret == -EPERM || ret == -EACCES || ret == -EAFNOSUPPORT)
		unit_skip("kernel network discovery unavailable");
	EXPECT_EQ(ret, -ENODEV);
}

static void multibuf_is_required_of_native_xdp_alone(void)
{
	const __u64 basic = NETDEV_XDP_ACT_BASIC;
	const __u64 sg = NETDEV_XDP_ACT_RX_SG;

	EXPECT_TRUE(xdp_multibuf_refused(basic));
	EXPECT_TRUE(xdp_multibuf_refused(basic | NETDEV_XDP_ACT_REDIRECT));
	EXPECT_FALSE(xdp_multibuf_refused(basic | sg));
	EXPECT_FALSE(xdp_multibuf_refused(0));
	EXPECT_FALSE(xdp_multibuf_refused(sg));
	EXPECT_STREQ(xdp_attach_strerror(XDP_ERR_NO_MULTIBUF),
		     "the device does not report multi-buffer XDP support");
	EXPECT_STREQ(xdp_attach_strerror(-EINVAL), strerror(EINVAL));
}

static void only_a_device_without_xdp_lacks_it(void)
{
	const __u64 basic = NETDEV_XDP_ACT_BASIC;

	EXPECT_TRUE(xdp_attach_unsupported(-EOPNOTSUPP, 0));
	EXPECT_FALSE(xdp_attach_unsupported(-EOPNOTSUPP, basic));
	EXPECT_FALSE(xdp_attach_unsupported(-EINVAL, 0));
	EXPECT_FALSE(xdp_attach_unsupported(0, 0));
	EXPECT_STREQ(xdp_attach_strerror(XDP_ERR_DRIVER_SETTINGS),
		     "the driver refuses XDP in its current settings");
	EXPECT_STREQ(xdp_attach_strerror(XDP_ERR_LINK_SCOPE),
		     "the link is not on the device it was made for");
}

static void a_driver_refusal_is_told_from_other_errors(void)
{
	EXPECT_TRUE(xdp_driver_refused(-EOPNOTSUPP));
	EXPECT_TRUE(xdp_driver_refused(-EINVAL));
	EXPECT_TRUE(xdp_driver_refused(-ENOSPC));
	EXPECT_TRUE(xdp_driver_refused(-ERANGE));
	EXPECT_FALSE(xdp_driver_refused(-EBUSY));
	EXPECT_FALSE(xdp_driver_refused(-ENOMEM));
	EXPECT_FALSE(xdp_driver_refused(-EPERM));
	EXPECT_FALSE(xdp_driver_refused(0));
}

static void attach_errors_never_alias_an_errno(void)
{
	EXPECT_EQ(xdp_attach_errno(XDP_ERR_NO_MULTIBUF), -EMEDIUMTYPE);
	EXPECT_EQ(xdp_attach_errno(XDP_ERR_DRIVER_SETTINGS), -ENOPROTOOPT);
	EXPECT_EQ(xdp_attach_errno(XDP_ERR_OCCUPIED), -EBUSY);
	EXPECT_EQ(xdp_attach_errno(XDP_ERR_LINK_SCOPE), -EREMOTE);
	EXPECT_EQ(xdp_attach_errno(-EBUSY), -EBUSY);
	EXPECT_TRUE(XDP_ERR_NO_NATIVE > 0);
	EXPECT_STREQ(xdp_attach_strerror(XDP_ERR_OCCUPIED),
		     "the device runs another XDP program");
	EXPECT_STREQ(xdp_attach_strerror(-EBUSY), strerror(EBUSY));
}

static size_t add_attr(__u8 *buf, size_t len, __u16 type,
		       const void *value, size_t size)
{
	struct nlattr attr = {
		.nla_len = (__u16)(NLA_HDRLEN + size),
		.nla_type = type,
	};

	memcpy(buf + len, &attr, sizeof(attr));
	memcpy(buf + len + NLA_HDRLEN, value, size);
	return len + NLA_ALIGN(attr.nla_len);
}

static void uncovered_devices_say_why(void)
{
	__u64 basic = NETDEV_XDP_ACT_BASIC, sg = NETDEV_XDP_ACT_RX_SG;

	EXPECT_STREQ(xdp_uncovered_reason(9, 0, basic | sg),
		     "another XDP program attached");
	EXPECT_STREQ(xdp_uncovered_reason(0, -EOPNOTSUPP, 0), "not attached");
	EXPECT_STREQ(xdp_uncovered_reason(0, 0, 0), "no native XDP");
	EXPECT_STREQ(xdp_uncovered_reason(0, 0, basic), "no multi-buffer XDP");
	EXPECT_STREQ(xdp_uncovered_reason(0, 0, basic | sg), "not attached");
}

static void link_messages_are_checked(void)
{
	struct ifinfomsg info = { .ifi_index = 12 };
	struct xdp_device dev;
	__u8 buf[256] = {};
	__u8 nested[32] = {};
	__u32 peer = 13;
	__s32 nsid = 4;
	size_t len, n;

	memcpy(buf, &info, sizeof(info));
	len = add_attr(buf, sizeof(info), IFLA_IFNAME, "veth0", sizeof("veth0"));
	len = add_attr(buf, len, IFLA_LINK, &peer, sizeof(peer));
	len = add_attr(buf, len, IFLA_LINK_NETNSID, &nsid, sizeof(nsid));
	n = add_attr(nested, 0, IFLA_INFO_KIND, "veth", sizeof("veth"));
	len = add_attr(buf, len, IFLA_LINKINFO | NLA_F_NESTED, nested, n);
	ASSERT_EQ(xdp_device_parse(buf, len, &dev), 0);
	EXPECT_STREQ(dev.name, "veth0");
	EXPECT_STREQ(dev.kind, "veth");
	EXPECT_UEQ(dev.ifindex, 12);
	EXPECT_UEQ(dev.peer_ifindex, 13);
	EXPECT_TRUE(dev.peer_other_netns);
	EXPECT_UEQ(xdp_device_attached(&dev), 0);
	for (n = 0; n < sizeof(info) + NLA_HDRLEN + sizeof("veth0"); n++)
		EXPECT_EQ(xdp_device_parse(buf, n, &dev), -EINVAL);
	EXPECT_EQ(xdp_device_parse(buf, len - 1, &dev), -EINVAL);
	len = add_attr(buf, len, IFLA_IFNAME, "other", sizeof("other"));
	EXPECT_EQ(xdp_device_parse(buf, len, &dev), -EINVAL);
	memset(buf, 0, sizeof(buf));
	memcpy(buf, &info, sizeof(info));
	len = add_attr(buf, sizeof(info), IFLA_IFNAME, "no-nul", 6);
	EXPECT_EQ(xdp_device_parse(buf, len, &dev), -EINVAL);
}

static void every_xdp_mode_is_read_from_the_dump(void)
{
	struct ifinfomsg info = { .ifi_index = 3 };
	__u32 drv = 21, skb = 22, hw = 23;
	__u8 buf[256] = {}, nested[64];
	struct xdp_device dev;
	size_t len, n, base;

	memcpy(buf, &info, sizeof(info));
	base = add_attr(buf, sizeof(info), IFLA_IFNAME, "eth0", sizeof("eth0"));
	memset(nested, 0, sizeof(nested));
	n = add_attr(nested, 0, IFLA_XDP_SKB_PROG_ID, &skb, sizeof(skb));
	len = add_attr(buf, base, IFLA_XDP | NLA_F_NESTED, nested, n);
	ASSERT_EQ(xdp_device_parse(buf, len, &dev), 0);
	EXPECT_UEQ(dev.xdp_drv_id, 0);
	EXPECT_UEQ(xdp_device_attached(&dev), skb);
	EXPECT_EQ(xdp_reconcile_action(true, xdp_device_attached(&dev), 7),
		  XDP_RECONCILE_OCCUPIED);

	memset(nested, 0, sizeof(nested));
	n = add_attr(nested, 0, IFLA_XDP_HW_PROG_ID, &hw, sizeof(hw));
	n = add_attr(nested, n, IFLA_XDP_DRV_PROG_ID, &drv, sizeof(drv));
	len = add_attr(buf, base, IFLA_XDP | NLA_F_NESTED, nested, n);
	ASSERT_EQ(xdp_device_parse(buf, len, &dev), 0);
	EXPECT_UEQ(xdp_device_attached(&dev), drv);
	EXPECT_UEQ(dev.xdp_other_id, hw);

	memset(nested, 0, sizeof(nested));
	n = add_attr(nested, 0, IFLA_XDP_DRV_PROG_ID, &drv, sizeof(__u16));
	len = add_attr(buf, base, IFLA_XDP | NLA_F_NESTED, nested, n);
	EXPECT_EQ(xdp_device_parse(buf, len, &dev), -EINVAL);
}

static void device_features_are_checked(void)
{
	__u64 value = NETDEV_XDP_ACT_BASIC | NETDEV_XDP_ACT_RX_SG, out = 0;
	__u32 ifindex = 7, small = 1;
	__u8 buf[64] = {};
	size_t len;

	len = add_attr(buf, GENL_HDRLEN, NETDEV_A_DEV_IFINDEX, &ifindex,
		       sizeof(ifindex));
	EXPECT_EQ(xdp_features_parse(buf, len, &out), -EINVAL);
	EXPECT_EQ(xdp_features_parse(buf, GENL_HDRLEN - 1, &out), -EINVAL);
	len = add_attr(buf, len, NETDEV_A_DEV_XDP_FEATURES, &value, sizeof(value));
	ASSERT_EQ(xdp_features_parse(buf, len, &out), 0);
	EXPECT_UEQ(out, value);
	len = add_attr(buf, GENL_HDRLEN, NETDEV_A_DEV_XDP_FEATURES, &small,
		       sizeof(small));
	EXPECT_EQ(xdp_features_parse(buf, len, &out), -EINVAL);
}

static void the_network_namespace_is_known(void)
{
	int ret;

	/* CI runs riscv64 under QEMU user emulation, which lacks the option. */
#ifdef __riscv
	unit_skip("SO_NETNS_COOKIE unavailable under emulation");
#endif
	ret = netns_initial();
	EXPECT_TRUE(ret == 0 || ret == -EXDEV);
}

static void kernel_discovery_revalidates_devices(void)
{
	struct xdp_device *devices = NULL;
	size_t count = 0, i;
	int ret;

	ret = xdp_devices_read(&devices, &count);
	if (ret == -EPERM || ret == -EACCES || ret == -EAFNOSUPPORT)
		unit_skip("kernel network discovery unavailable");
	ASSERT_EQ(ret, 0);
	EXPECT_TRUE(count > 0);
	for (i = 0; i < count; i++) {
		EXPECT_EQ(xdp_device_verify(&devices[i]), 0);
		if (i)
			EXPECT_TRUE(devices[i - 1].ifindex < devices[i].ifindex);
	}
	xfree(devices, count * sizeof(*devices));
}

#define ALTNAME_SIZE	128U
#define ALTNAMES_MAX	496U
#define LOOPBACK_IFINDEX	1

/* The kernel's answer to one request: 0 or a negative errno. */
static int rtnl_request(int fd, __u8 *msg, size_t len, __u16 type)
{
	struct nlmsghdr hdr = {
		.nlmsg_len = (__u32)len,
		.nlmsg_type = type,
		.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
	};
	__u8 answer[NLMSG_LENGTH(sizeof(struct nlmsgerr)) + 256];
	struct nlmsgerr err;

	memcpy(msg, &hdr, sizeof(hdr));
	if (send(fd, msg, len, 0) < 0)
		return -errno;
	if (recv(fd, answer, sizeof(answer), 0) < (ssize_t)NLMSG_LENGTH(sizeof(err)))
		return -EBADMSG;
	memcpy(&err, answer + NLMSG_HDRLEN, sizeof(err));
	return err.error;
}

/* Every name fills its 127 bytes, as the largest answer needs. */
static int add_alternative_name(int fd, __u32 nr)
{
	struct ifinfomsg info = { .ifi_index = LOOPBACK_IFINDEX };
	__u8 msg[NLMSG_HDRLEN + sizeof(info) + 2 * NLA_HDRLEN + ALTNAME_SIZE] = {};
	__u8 nested[NLA_HDRLEN + ALTNAME_SIZE] = {};
	char name[ALTNAME_SIZE];
	size_t len, n;

	memset(name, 'x', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	name[0] = (char)('a' + nr / 26 / 26);
	name[1] = (char)('a' + nr / 26 % 26);
	name[2] = (char)('a' + nr % 26);
	memcpy(msg + NLMSG_HDRLEN, &info, sizeof(info));
	n = add_attr(nested, 0, IFLA_ALT_IFNAME, name, sizeof(name));
	len = add_attr(msg, NLMSG_HDRLEN + sizeof(info),
		       IFLA_PROP_LIST | NLA_F_NESTED, nested, n);
	return rtnl_request(fd, msg, len, RTM_NEWLINKPROP);
}

/*
 * A dump the kernel sizes by its default ends at such a device with no
 * error, and the device's answer of 66292 bytes fits no buffer of 64 KiB.
 */
static void a_device_with_every_alternative_name_is_read(void)
{
	struct xdp_device *devices = NULL;
	size_t count = 0;
	int fd, ret;
	__u32 i;

	if (geteuid())
		unit_skip("needs root for a network namespace");
	if (unshare(CLONE_NEWNET))
		unit_skip("no network namespace to be had");
	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	ASSERT_TRUE(fd >= 0);
	ret = add_alternative_name(fd, 0);
	if (ret == -EOPNOTSUPP)
		unit_skip("the kernel takes no alternative names");
	ASSERT_EQ(ret, 0);
	for (i = 1; i < ALTNAMES_MAX; i++)
		ASSERT_EQ(add_alternative_name(fd, i), 0);
	close(fd);

	ASSERT_EQ(xdp_devices_read(&devices, &count), 0);
	ASSERT_UEQ(count, 1);
	EXPECT_UEQ(devices[0].ifindex, LOOPBACK_IFINDEX);
	EXPECT_STREQ(devices[0].name, "lo");
	EXPECT_EQ(xdp_device_verify(&devices[0]), 0);
	xfree(devices, count * sizeof(*devices));
}

static void a_dump_the_kernel_cut_short_starts_over(void)
{
	struct xdp_device *devices = NULL;
	size_t count = 0;
	int ret;

	dumps_to_cut = 4;
	ret = xdp_devices_read(&devices, &count);
	if (ret == -EPERM || ret == -EACCES || ret == -EAFNOSUPPORT)
		unit_skip("kernel network discovery unavailable");
	ASSERT_EQ(ret, 0);
	EXPECT_TRUE(count > 0);
	EXPECT_UEQ(dumps_to_cut, 0);
	xfree(devices, count * sizeof(*devices));
}

static void a_dump_cut_short_every_time_fails(void)
{
	struct xdp_device *devices = NULL;
	size_t count = 0;
	int ret;

	dumps_to_cut = 5;
	ret = xdp_devices_read(&devices, &count);
	if (ret == -EPERM || ret == -EACCES || ret == -EAFNOSUPPORT)
		unit_skip("kernel network discovery unavailable");
	EXPECT_EQ(ret, -EAGAIN);
	EXPECT_UEQ(count, 0);
	EXPECT_UEQ(dumps_to_cut, 0);
}

static const struct unit_case cases[] = {
	UNIT_CASE(classes_are_exclusive),
	UNIT_CASE(netdevsim_is_virtual_whatever_its_port_says),
	UNIT_CASE(xen_netback_is_virtual_though_named_vif),
	UNIT_CASE(veth_peers_are_namespace_aware),
	UNIT_CASE(veth_without_a_peer_is_not_selected),
	UNIT_CASE(unresolved_devices_sit_out),
	UNIT_CASE(a_device_is_found_by_its_ifindex),
	UNIT_CASE(reconcile_never_touches_another_program),
	UNIT_CASE(a_refusal_is_the_kernels_answer_about_the_device),
	UNIT_CASE(a_failed_attach_asks_whether_the_device_is_gone),
	UNIT_CASE(no_device_is_read_for_an_index_none_has),
	UNIT_CASE(multibuf_is_required_of_native_xdp_alone),
	UNIT_CASE(uncovered_devices_say_why),
	UNIT_CASE(only_a_device_without_xdp_lacks_it),
	UNIT_CASE(a_driver_refusal_is_told_from_other_errors),
	UNIT_CASE(attach_errors_never_alias_an_errno),
	UNIT_CASE(every_xdp_mode_is_read_from_the_dump),
	UNIT_CASE(device_features_are_checked),
	UNIT_CASE(link_messages_are_checked),
	UNIT_CASE(the_network_namespace_is_known),
	UNIT_CASE(kernel_discovery_revalidates_devices),
	UNIT_CASE(a_device_with_every_alternative_name_is_read),
	UNIT_CASE(a_dump_the_kernel_cut_short_starts_over),
	UNIT_CASE(a_dump_cut_short_every_time_fails),
	{}
};

UNIT_SUITE(xdp, cases);

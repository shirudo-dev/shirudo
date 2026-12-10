// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <net/if.h>
#include <linux/genetlink.h>
#include <linux/netdev.h>
#include <linux/rtnetlink.h>

#include "unit.h"
#include "xdp.h"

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

static void a_link_is_placed_by_the_device_that_runs_its_program(void)
{
	__u32 lo = if_nametoindex("lo");
	struct xdp_device dev, placed;
	int ret;

	EXPECT_EQ(xdp_link_place(0, 5, &placed), LINK_GONE);
	ret = xdp_link_place(0x7ffffff0, 5, &placed);
	if (ret == -EPERM || ret == -EACCES || ret == -EAFNOSUPPORT)
		unit_skip("kernel network discovery unavailable");
	EXPECT_EQ(ret, LINK_AWAY);
	if (!lo)
		unit_skip("no loopback device");
	ASSERT_EQ(xdp_device_read(lo, &dev), 0);
	EXPECT_EQ(xdp_link_place(lo, ~dev.xdp_drv_id, &placed), LINK_AWAY);
	ASSERT_EQ(xdp_link_place(lo, dev.xdp_drv_id, &placed), LINK_HERE);
	EXPECT_STREQ(placed.name, "lo");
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

static void a_device_shows_only_some_refusals(void)
{
	__u64 basic = NETDEV_XDP_ACT_BASIC, sg = NETDEV_XDP_ACT_RX_SG;

	EXPECT_EQ(xdp_refusal_shown(9, 0, basic | sg), XDP_ERR_OCCUPIED);
	EXPECT_EQ(xdp_refusal_shown(9, -EOPNOTSUPP, 0), XDP_ERR_OCCUPIED);
	EXPECT_EQ(xdp_refusal_shown(0, 0, 0), XDP_ERR_NO_NATIVE);
	EXPECT_EQ(xdp_refusal_shown(0, 0, basic), XDP_ERR_NO_MULTIBUF);
	EXPECT_EQ(xdp_refusal_shown(0, 0, basic | sg), 0);
	EXPECT_EQ(xdp_refusal_shown(0, -EOPNOTSUPP, 0), 0);
}

static void link_messages_are_checked(void)
{
	struct ifinfomsg info = { .ifi_index = 12 };
	struct xdp_device dev;
	__u8 buf[256] = {};
	__u32 peer = 13;
	size_t len, n;

	memcpy(buf, &info, sizeof(info));
	len = add_attr(buf, sizeof(info), IFLA_IFNAME, "veth0", sizeof("veth0"));
	len = add_attr(buf, len, IFLA_LINK, &peer, sizeof(peer));
	ASSERT_EQ(xdp_device_parse(buf, len, &dev), 0);
	EXPECT_STREQ(dev.name, "veth0");
	EXPECT_UEQ(dev.ifindex, 12);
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

static void every_xdp_mode_is_read_from_the_answer(void)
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

static const struct unit_case cases[] = {
	UNIT_CASE(a_refusal_is_the_kernels_answer_about_the_device),
	UNIT_CASE(a_failed_attach_asks_whether_the_device_is_gone),
	UNIT_CASE(no_device_is_read_for_an_index_none_has),
	UNIT_CASE(a_link_is_placed_by_the_device_that_runs_its_program),
	UNIT_CASE(multibuf_is_required_of_native_xdp_alone),
	UNIT_CASE(uncovered_devices_say_why),
	UNIT_CASE(a_device_shows_only_some_refusals),
	UNIT_CASE(only_a_device_without_xdp_lacks_it),
	UNIT_CASE(a_driver_refusal_is_told_from_other_errors),
	UNIT_CASE(attach_errors_never_alias_an_errno),
	UNIT_CASE(every_xdp_mode_is_read_from_the_answer),
	UNIT_CASE(device_features_are_checked),
	UNIT_CASE(link_messages_are_checked),
	UNIT_CASE(the_network_namespace_is_known),
	{}
};

UNIT_SUITE(xdp, cases);

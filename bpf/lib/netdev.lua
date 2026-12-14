-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- Network devices for an attach script, as netlink reports them. A upatch
-- names this file before its own in its attach manifest. The numbers are
-- those of linux/rtnetlink.h, linux/if_link.h, linux/if_arp.h, linux/if.h,
-- linux/genetlink.h and linux/netdev.h.

netdev = {}

local NETLINK_ROUTE = 0
local NETLINK_GENERIC = 16

local RTM_GETLINK = 18
local IFINFOMSG_LEN = 16
local RTEXT_FILTER_SKIP_STATS = 8

local IFLA_IFNAME = 3
local IFLA_MTU = 4
local IFLA_LINK = 5
local IFLA_MASTER = 10
local IFLA_LINKINFO = 18
local IFLA_IFALIAS = 20
local IFLA_EXT_MASK = 29
local IFLA_LINK_NETNSID = 37
local IFLA_PROP_LIST = 52
local IFLA_ALT_IFNAME = 53
local IFLA_PARENT_DEV_NAME = 56
local IFLA_PARENT_DEV_BUS_NAME = 57

local NLA_HDRLEN = 4
local NLA_TYPE_MASK = 0x3fff

local IFLA_INFO_KIND = 1
local IFLA_INFO_DATA = 2
local IFLA_INFO_SLAVE_KIND = 4

local IFF_UP = 0x1
local IFF_LOOPBACK = 0x8
local ARPHRD_ETHER = 1
local ETH_HLEN = 14

local GENL_ID_CTRL = 16
local GENL_HDRLEN = 4
local CTRL_CMD_GETFAMILY = 3
local CTRL_ATTR_FAMILY_ID = 1
local CTRL_ATTR_FAMILY_NAME = 2

local NETDEV_CMD_DEV_GET = 1
local NETDEV_A_DEV_IFINDEX = 1
local NETDEV_A_DEV_XDP_FEATURES = 3

local function text(slot, type, off)
	local attr = slot and slot:attr(type, off)

	return attr and attr:cstring(0, attr:len()) or ""
end

local function number(slot, type, off)
	local attr = slot and slot:attr(type, off)

	return attr and attr:u32(0) or nil
end

-- The text of every attribute of one type in a nest. slot:attr() returns
-- the first one only, and a device has as many alternative names as it
-- was given.
local function texts(nest, type)
	local found = {}
	local len = nest and nest:len() or 0
	local off = 0

	while len - off >= NLA_HDRLEN do
		local size = nest:u16(off)

		if size < NLA_HDRLEN or size > len - off then
			break
		end
		if bit.band(nest:u16(off + 2), NLA_TYPE_MASK) == type then
			found[#found + 1] = nest:cstring(off + NLA_HDRLEN, size - NLA_HDRLEN)
		end
		off = off + size + (4 - size % 4) % 4
	end
	return found
end

-- One record for each device of the network namespace shirudo runs in.
function netdev.list()
	-- struct ifinfomsg, then IFLA_EXT_MASK. Without a mask the kernel
	-- ends the dump, with no error, at a device whose answer does not
	-- fit its default buffer, and 235 alternative names do that. The
	-- statistics this mask leaves out are most of an answer, and
	-- nothing here reads them.
	local request = string.rep("\0", IFINFOMSG_LEN) ..
		shirudo.u16le(8) .. shirudo.u16le(IFLA_EXT_MASK) ..
		shirudo.u32le(RTEXT_FILTER_SKIP_STATS)
	local devices = {}

	for _, msg in ipairs(shirudo.nl_dump(NETLINK_ROUTE, RTM_GETLINK, request)) do
		local info = msg:attr(IFLA_LINKINFO, IFINFOMSG_LEN)
		local flags = msg:u32(8)

		devices[#devices + 1] = {
			ifindex = msg:u32(4),
			type = msg:u16(2),
			flags = flags,
			up = bit.band(flags, IFF_UP) ~= 0,
			loopback = bit.band(flags, IFF_LOOPBACK) ~= 0,
			name = text(msg, IFLA_IFNAME, IFINFOMSG_LEN),
			altnames = texts(msg:attr(IFLA_PROP_LIST, IFINFOMSG_LEN), IFLA_ALT_IFNAME),
			alias = text(msg, IFLA_IFALIAS, IFINFOMSG_LEN),
			mtu = number(msg, IFLA_MTU, IFINFOMSG_LEN) or 0,
			-- The ifindex of the device below, or of a pair's
			-- other end, and of the device above: 0 without one.
			link = number(msg, IFLA_LINK, IFINFOMSG_LEN) or 0,
			master = number(msg, IFLA_MASTER, IFINFOMSG_LEN) or 0,
			-- The id this namespace has for the one that holds
			-- the device link names. The kernel leaves it out
			-- while that device is here.
			link_netns = number(msg, IFLA_LINK_NETNSID, IFINFOMSG_LEN),
			bus = text(msg, IFLA_PARENT_DEV_BUS_NAME, IFINFOMSG_LEN),
			parent = text(msg, IFLA_PARENT_DEV_NAME, IFINFOMSG_LEN),
			kind = text(info, IFLA_INFO_KIND),
			slave_kind = text(info, IFLA_INFO_SLAVE_KIND),
			-- The attributes of the kind as a slot, or nil: a
			-- bond's mode, a vlan's id.
			data = info and info:attr(IFLA_INFO_DATA),
		}
	end
	return devices
end

-- Whether the device answers to the name: its own or an alternative one.
-- The kernel keeps both in one table for each namespace, so at most one
-- device does.
function netdev.known_as(dev, name)
	if dev.name == name then
		return true
	end
	for _, alt in ipairs(dev.altnames) do
		if alt == name then
			return true
		end
	end
	return false
end

-- Whether the device is the end of a veth or netkit pair that stayed
-- here while its peer is in another namespace, as the end of a pod's
-- pair on the node is. A pair with both ends here has no such end yet:
-- either may still be the one that leaves.
function netdev.endpoint(dev)
	return (dev.kind == "veth" or dev.kind == "netkit") and dev.link_netns ~= nil
end

-- The bytes before the network header of a packet on the device.
function netdev.l2_len(dev)
	return dev.type == ARPHRD_ETHER and ETH_HLEN or 0
end

local function genl_family(name)
	local request = string.char(CTRL_CMD_GETFAMILY, 1, 0, 0)

	for _, msg in ipairs(shirudo.nl_dump(NETLINK_GENERIC, GENL_ID_CTRL, request)) do
		if text(msg, CTRL_ATTR_FAMILY_NAME, GENL_HDRLEN) == name then
			return msg:attr(CTRL_ATTR_FAMILY_ID, GENL_HDRLEN):u16(0)
		end
	end
	error("no generic netlink family " .. name)
end

-- The XDP features of each device, the bits of enum netdev_xdp_act as a
-- decimal string under its ifindex: a number here holds 53 bits.
function netdev.xdp_features()
	local request = string.char(NETDEV_CMD_DEV_GET, 1, 0, 0)
	local features = {}

	for _, msg in ipairs(shirudo.nl_dump(NETLINK_GENERIC, genl_family("netdev"), request)) do
		local ifindex = number(msg, NETDEV_A_DEV_IFINDEX, GENL_HDRLEN)
		local value = msg:attr(NETDEV_A_DEV_XDP_FEATURES, GENL_HDRLEN)

		if ifindex then
			features[ifindex] = value and value:u64(0) or "0"
		end
	end
	return features
end

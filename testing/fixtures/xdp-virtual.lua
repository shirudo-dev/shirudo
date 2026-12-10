-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- xdp_virtual on each device a driver made without hardware below it. Of
-- a veth pair whose ends are both here that is the end with the lower
-- index, as a frame the other end sends arrives there; of a pair that
-- crosses into another namespace it is the end here. veth has native
-- XDP, so a veth that refuses the program fails the load; a device of
-- another kind is left out when it does.
--
-- Two names are for the tests: a device with the alias left-out is in no
-- plan, and a device named xdpfail makes the script fail.

local function virtual(dev)
	return dev.kind ~= "" and dev.bus == "" and not dev.loopback and
	       dev.alias ~= "left-out"
end

local function selected(dev, by_index)
	local peer = by_index[dev.link]

	if not virtual(dev) then
		return false
	end
	if dev.kind ~= "veth" or dev.link_netns then
		return true
	end
	return peer ~= nil and peer.kind == "veth" and
	       peer.link == dev.ifindex and dev.ifindex < peer.ifindex
end

function attach(input)
	local devices = netdev.list()
	local plan = { links = {} }
	local by_index = {}

	for _, dev in ipairs(devices) do
		if dev.name == "xdpfail" then
			error("a device is named xdpfail")
		end
		by_index[dev.ifindex] = dev
	end
	for _, dev in ipairs(devices) do
		if selected(dev, by_index) then
			plan.links[#plan.links + 1] = {
				program = "xdp_virtual",
				ifindex = dev.ifindex,
				on_refusal = dev.kind == "veth" and "fail" or "skip",
			}
		end
	end
	return plan
end

-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- mtu_in on each veth end the tests make, which they name mapt and a
-- digit, and the MTU of that end in dev_mtu under its index.
--
-- Two names are for the tests: while a device is named mapshort the plan
-- has a value of two bytes for dev_mtu, which takes four, and while one
-- is named mapabsent it has an entry for a map the upatch does not have.

local function selected(dev)
	return dev.kind == "veth" and dev.name:sub(1, 4) == "mapt"
end

function attach(input)
	local plan = { links = {}, maps = {} }

	for _, dev in ipairs(netdev.list()) do
		local key = shirudo.u32le(dev.ifindex)

		if dev.name == "mapshort" then
			plan.maps[#plan.maps + 1] = {
				map = "dev_mtu", key = key, value = shirudo.u16le(dev.mtu),
			}
		elseif dev.name == "mapabsent" then
			plan.maps[#plan.maps + 1] = {
				map = "absent", key = key, value = shirudo.u32le(dev.mtu),
			}
		elseif selected(dev) then
			plan.links[#plan.links + 1] = {
				program = "mtu_in", ifindex = dev.ifindex,
			}
			plan.maps[#plan.maps + 1] = {
				map = "dev_mtu", key = key, value = shirudo.u32le(dev.mtu),
			}
		end
	end
	return plan
end

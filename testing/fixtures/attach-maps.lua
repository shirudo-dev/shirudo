-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- mtu_in on each veth end the tests make, which they name mapt and a
-- digit, and the MTU of that end in dev_mtu and in dev_seen under its
-- index. The plan owns dev_seen, so the entry of an end that is gone
-- leaves that map and stays in dev_mtu. The script reads mapt from the
-- .rodata of the upatch, so a run that is not handed it fails.
--
-- Three names are for the tests: while a device is named mapshort the
-- plan has a value of two bytes for dev_mtu, which takes four, while one
-- is named mapabsent it has an entry for a map the upatch does not have,
-- and while one is named mapown it owns dev_hits, which mtu_in writes.

local function selected(dev, prefix)
	return dev.kind == "veth" and dev.name:sub(1, #prefix) == prefix
end

function attach(input)
	local plan = { links = {}, maps = {}, owned = { "dev_seen" } }
	local prefix = input.rodata.attach_maps_prefix:cstring(0, 8)

	for _, dev in ipairs(netdev.list()) do
		local key = shirudo.u32le(dev.ifindex)

		if dev.name == "mapown" then
			plan.owned[#plan.owned + 1] = "dev_hits"
		elseif dev.name == "mapshort" then
			plan.maps[#plan.maps + 1] = {
				map = "dev_mtu", key = key, value = shirudo.u16le(dev.mtu),
			}
		elseif dev.name == "mapabsent" then
			plan.maps[#plan.maps + 1] = {
				map = "absent", key = key, value = shirudo.u32le(dev.mtu),
			}
		elseif selected(dev, prefix) then
			plan.links[#plan.links + 1] = {
				program = "mtu_in", ifindex = dev.ifindex,
			}
			plan.maps[#plan.maps + 1] = {
				map = "dev_mtu", key = key, value = shirudo.u32le(dev.mtu),
			}
			plan.maps[#plan.maps + 1] = {
				map = "dev_seen", key = key, value = shirudo.u32le(dev.mtu),
			}
		end
	end
	return plan
end

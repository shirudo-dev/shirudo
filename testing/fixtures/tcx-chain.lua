-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- tcx_in and tcx_out on each veth end the tests make, which they name
-- tcxt and a digit, and not on its peer. Nothing refuses a tcx link but
-- a chain that is full, so a device that does fails the load.

local function selected(dev)
	return dev.kind == "veth" and dev.name:sub(1, 4) == "tcxt"
end

function attach(input)
	local plan = { links = {} }

	for _, dev in ipairs(netdev.list()) do
		if selected(dev) then
			for _, program in ipairs({ "tcx_in", "tcx_out" }) do
				plan.links[#plan.links + 1] = {
					program = program,
					ifindex = dev.ifindex,
				}
			end
		end
	end
	return plan
end

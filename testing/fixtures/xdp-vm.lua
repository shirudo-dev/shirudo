-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- xdp_vm on each adapter a hypervisor gives a guest over virtio.

function attach(input)
	local plan = { links = {} }

	for _, dev in ipairs(netdev.list()) do
		if dev.bus == "virtio" then
			plan.links[#plan.links + 1] = {
				program = "xdp_vm", ifindex = dev.ifindex,
			}
		end
	end
	return plan
end

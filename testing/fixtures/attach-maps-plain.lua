-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The MTU of each veth end the tests make, which they name mapq and a
-- digit, in dev_mtu under its index. The upatch has no program that goes
-- on a device, so its plan has no link.

function attach(input)
	local plan = { links = {}, maps = {} }

	for _, dev in ipairs(netdev.list()) do
		if dev.kind == "veth" and dev.name:sub(1, 4) == "mapq" then
			plan.maps[#plan.maps + 1] = {
				map = "dev_mtu",
				key = shirudo.u32le(dev.ifindex),
				value = shirudo.u32le(dev.mtu),
			}
		end
	end
	return plan
end

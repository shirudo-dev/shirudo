-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

local OUTCOMES = {
	[0] = "accepted",
	[1] = "rejected",
	[2] = "dropped",
	[3] = "unauthorized",
}

local function total(entry, stride, cpus)
	local sum = "0"
	for cpu = 0, cpus - 1 do
		sum = shirudo.u64_add(sum, shirudo.hex_u64(entry.value_hex, cpu * stride))
	end
	return sum
end

function decode(input)
	local data = input.data
	local stride = math.ceil((data.value_size or 8) / 8) * 8
	local cpus = data.n_cpus or 1
	local points = {}

	for _, entry in ipairs(data.entries or {}) do
		local outcome = OUTCOMES[tonumber(entry.key_hex:sub(1, 2), 16)]
		if outcome ~= nil then
			points[#points + 1] = {
				startTimeUnixNano = input.startTimeUnixNano,
				timeUnixNano = input.timeUnixNano,
				asInt = total(entry, stride, cpus),
				attributes = {
					{key = "outcome", value = {stringValue = outcome}},
				},
			}
		end
	end

	return {
		{
			name = "shirudo.metrics_bridge.reports",
			unit = "1",
			description = "Reports to the metrics bridge upatch, by what became of them",
			sum = {
				aggregationTemporality = 2,
				isMonotonic = true,
				dataPoints = points,
			},
		},
	}
end

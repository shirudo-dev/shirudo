-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

local KEY_COOKIE = 0
local KEY_KIND = 8
local KEY_NAME = 16
local NAME_LEN = 48
local VAL_VALUE = 0
local VAL_EVENTS = 8
local COUNTER = "c"
local GAUGE = "g"

local sub = string.sub
local concat = table.concat

local CHAR = {}
for byte = 0, 255 do
	CHAR[string.format("%02x", byte)] = string.char(byte)
end

local function name_at(hex, off)
	local chars = {}
	local at = 2 * off + 1
	for n = 1, NAME_LEN do
		local pair = sub(hex, at, at + 1)
		if pair == "00" or pair == "" then
			break
		end
		chars[n] = CHAR[pair]
		at = at + 2
	end
	return concat(chars)
end

local function point(input, entry, value)
	return {
		startTimeUnixNano = input.startTimeUnixNano,
		timeUnixNano = input.timeUnixNano,
		asInt = value,
		attributes = {
			{key = "cgroup_id", value = {intValue = shirudo.hex_u64(entry.key_hex, KEY_COOKIE)}},
		},
	}
end

local function metric(name, kind, points)
	local description = "Metrics collected by the metrics bridge upatch"
	if kind == GAUGE then
		return {
			name = "shirudo.app." .. name,
			unit = "1",
			description = description,
			gauge = {dataPoints = points},
		}
	end
	return {
		name = "shirudo.app." .. name,
		unit = "1",
		description = description,
		sum = {
			aggregationTemporality = 2,
			isMonotonic = true,
			dataPoints = points,
		},
	}
end

function decode(input)
	local groups = {}
	local order = {}

	for _, entry in ipairs(input.data.entries or {}) do
		local kind = CHAR[sub(entry.key_hex, 2 * KEY_KIND + 1, 2 * KEY_KIND + 2)]
		local name = name_at(entry.key_hex, KEY_NAME)
		if (kind == COUNTER or kind == GAUGE) and #name > 0 then
			local id = kind .. "/" .. name
			if groups[id] == nil then
				groups[id] = {name = name, kind = kind, points = {}}
				order[#order + 1] = id
			end
			local points = groups[id].points
			points[#points + 1] = point(input, entry,
				shirudo.hex_u64(entry.value_hex, VAL_VALUE))
		end
	end

	table.sort(order)
	local metrics = {}
	for _, id in ipairs(order) do
		local group = groups[id]
		metrics[#metrics + 1] = metric(group.name, group.kind, group.points)
	end
	return metrics
end

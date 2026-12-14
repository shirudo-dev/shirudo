-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- tls-pqc-kex: both probes in every libssl of libssl.lua that the node
-- has, at the offsets of its build, the labels of servers.lua, and a
-- report of the libraries and their probes.

-- The builds in an order that does not change from run to run.
local function build_ids()
	local ids = {}

	for id in pairs(libssl.builds) do
		ids[#ids + 1] = id
	end
	table.sort(ids)
	return ids
end

-- The bytes a hexadecimal text names.
local function bytes(hex)
	local out = {}

	for i = 1, #hex, 2 do
		out[#out + 1] = string.char(tonumber(hex:sub(i, i + 1), 16))
	end
	return table.concat(out)
end

-- What refuse_classical reads from its link, each value in 16 bits.
local function cookie(id, build)
	local ret, server = build.callback_ret, build.connection_server

	if ret < 1 or ret > 0xffff or server < 0 or server > 0xffff then
		error("libssl.lua: build " .. id .. " has a distance or an offset out of range")
	end
	return ret + server * 0x10000
end

function attach(input)
	local plan = { links = {}, labels = servers }

	for _, path in ipairs(libssl.paths) do
		local found = shirudo.build_id(path)

		-- A node without the library has nothing to hold to ML-KEM.
		-- A library the table does not know must not go unnoticed.
		if found and not libssl.builds[found] then
			error("libssl build " .. found .. " at " .. path ..
			      " is not in libssl.lua")
		end
		-- Every build is named, not the one found alone: a server
		-- that started before an upgrade still runs the old file, and
		-- its links stay for as long as the plan names them.
		for _, id in ipairs(build_ids()) do
			local build = libssl.builds[id]

			plan.links[#plan.links + 1] = {
				program = "refuse_classical", file = path, build_id = id,
				offset = build.security_callback,
				expect = bytes(build.security_callback_bytes),
				cookie = cookie(id, build), on_refusal = "skip",
			}
			plan.links[#plan.links + 1] = {
				program = "count_blocked", file = path, build_id = id,
				offset = build.statem_fatal,
				expect = bytes(build.statem_fatal_bytes),
				on_refusal = "skip",
			}
		end
	end
	return plan
end

-- The body of the log record shirudo exports for the upatch: each library
-- path, the build the node has there, and the probes shirudo holds in a
-- file the path names or named, with those the build at the path refused.
function export(input)
	local libraries = {}

	for _, path in ipairs(libssl.paths) do
		local found = shirudo.build_id(path)
		local probes = {}

		for _, link in ipairs(input.attached) do
			if link.file == path and
			   (link.state == "attached" or link.build_id == found) then
				probes[#probes + 1] = {
					program = link.program,
					build_id = link.build_id,
					offset = link.offset,
					state = link.state,
					reason = link.reason,
					current = link.build_id == found,
				}
			end
		end
		libraries[#libraries + 1] = {
			path = path,
			build_id = found or "",
			probes = probes,
		}
	end
	return { libraries = libraries }
end

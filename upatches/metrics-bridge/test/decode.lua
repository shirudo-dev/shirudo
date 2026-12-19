-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- Runs a decoder the way shirudo does, without shirudo: the host functions
-- it offers, the library functions it removes and its instruction limit.
--
--   luajit decode.lua <decoder.lua> <input.lua>
--   luajit decode.lua <decoder.lua> --synthetic <entries>
--
-- <input.lua> returns the input table. --synthetic makes a map of that
-- many counters with 47-character names, the longest the BPF program
-- accepts. The result is printed as JSON, and the instructions the
-- decoder took go to standard error.

local LIMIT = 1000000
local STEP = 1000

local write = io.stdout
local errout = io.stderr
local sethook = debug.sethook
local format, rep, byte = string.format, string.rep, string.byte
local concat, sort = table.concat, table.sort
local load_file = loadfile
local run_file = dofile

local function hex_u64(hex, off)
	local value = 0
	for i = 7, 0, -1 do
		local at = 2 * (off + i) + 1
		value = value * 256 + tonumber(hex:sub(at, at + 1), 16)
	end
	return format("%.0f", value)
end

local function u64_add(a, b)
	return format("%.0f", tonumber(a) + tonumber(b))
end

local function json(value)
	local kind = type(value)
	if kind == "string" then
		return format("%q", value)
	elseif kind == "table" then
		local parts = {}
		if #value > 0 then
			for _, item in ipairs(value) do
				parts[#parts + 1] = json(item)
			end
			return "[" .. concat(parts, ",") .. "]"
		end
		local keys = {}
		for key in pairs(value) do
			keys[#keys + 1] = key
		end
		sort(keys)
		for _, key in ipairs(keys) do
			parts[#parts + 1] = json(key) .. ":" .. json(value[key])
		end
		return "{" .. concat(parts, ",") .. "}"
	end
	return tostring(value)
end

local function hex_of(text)
	local chars = {}
	for i = 1, #text do
		chars[#chars + 1] = format("%02x", byte(text, i))
	end
	return concat(chars)
end

local function synthetic(count)
	local entries = {}
	for i = 1, count do
		local name = ("m" .. i .. rep("x", 47)):sub(1, 47)
		entries[#entries + 1] = {
			key_hex = rep("00", 8) .. "63" .. rep("00", 7) ..
				  hex_of(name) .. "00",
			value_hex = "0100000000000000" .. "0100000000000000",
		}
	end
	return {
		startTimeUnixNano = "1",
		timeUnixNano = "2",
		data = {entries = entries},
	}
end

local function load_input(args)
	if args[2] == "--synthetic" then
		return synthetic(tonumber(args[3]))
	end
	return run_file(args[2])
end

local input = load_input(arg)
local chunk = assert(load_file(arg[1]))

jit.off()
shirudo = {hex_u64 = hex_u64, u64_add = u64_add}
for _, name in ipairs({"find", "match", "gmatch", "gsub"}) do
	string[name] = nil
end
for _, name in ipairs({"io", "os", "package", "require", "debug", "jit", "ffi",
		       "dofile", "loadfile", "load", "loadstring", "module",
		       "collectgarbage", "newproxy", "xpcall", "print"}) do
	_G[name] = nil
end

local steps = 0
sethook(function()
	steps = steps + 1
	if steps * STEP > LIMIT then
		error("decoder instruction limit exceeded")
	end
end, "", STEP)

local entry = chunk()
if entry == nil then
	entry = decode
elseif type(entry) == "table" then
	entry = entry.decode
end
local result = entry(input)
sethook()

write:write(json(result), "\n")
errout:write(format("instructions: about %d\n", steps * STEP))

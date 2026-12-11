-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The files of the policies of sandbox.toml, as the labels of the plan.
-- gen_policy.py packs them into sandbox_files, struct sandbox_files of
-- app-sandbox.bpf.c: a count in the first four of eight bytes, then for
-- each file a bit in eight bytes and a path in 256.

local HEADER_SIZE = 8
local BIT_SIZE = 8
local PATH_SIZE = 256

function attach(input)
	local files = input.rodata.sandbox_files
	local labels = {}

	for i = 0, files:u32(0) - 1 do
		local at = HEADER_SIZE + i * (BIT_SIZE + PATH_SIZE)

		labels[i + 1] = {
			path = files:cstring(at + BIT_SIZE, PATH_SIZE),
			bit = tonumber(files:u64(at)),
		}
	end
	return { links = {}, labels = labels }
end

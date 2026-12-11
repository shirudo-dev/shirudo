-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The executables of t9106, each with the bit its program decides by.

local DIR = "/tmp/shirudo-policy-exec-graph/"

function attach(input)
	return {
		links = {},
		labels = {
			{ path = DIR .. "exec-1", bit = 0x1 },
			{ path = DIR .. "exec-2", bit = 0x2 },
			{ path = DIR .. "exec-4", bit = 0x4 },
			{ path = DIR .. "socket-a", bit = 0x8 },
			{ path = DIR .. "socket-b", bit = 0x10 },
		},
	}
end

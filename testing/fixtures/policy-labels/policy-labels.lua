-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The files t3109 expects labeled: an executable its program refuses, a
-- file with two bits, an executable whose sockets its program refuses,
-- and the files of a pattern.

local DIR = "/tmp/shirudo-policy-label-test/"

function attach(input)
	return {
		links = {},
		labels = {
			{ path = DIR .. "executable", bit = 0x1 },
			{ path = DIR .. "ordinary", bit = 0x2 },
			{ path = DIR .. "ordinary", bit = 0x4 },
			{ path = DIR .. "socket-executable", bit = 0x10 },
			{ path = DIR .. "match-*", bit = 0x20 },
		},
	}
end

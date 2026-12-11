-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- Labels the files of one directory: a file by its path, twice, the files
-- a pattern matches, a file whose execution the program refuses, and a
-- path that names no file.

local DIR = "/tmp/shirudo-attach-labels/"

function attach(input)
	return {
		links = {},
		labels = {
			{ path = DIR .. "server", bit = 0x1 },
			{ path = DIR .. "worker-*", bit = 0x2 },
			{ path = DIR .. "server", bit = 0x4 },
			{ path = DIR .. "denied", bit = 0x8 },
			{ path = DIR .. "absent", bit = 0x10 },
		},
	}
end

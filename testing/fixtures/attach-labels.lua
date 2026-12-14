-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- Labels the files of one directory: a file by its path, twice, the files
-- a pattern matches, a file whose execution the program refuses, a path
-- that names no file, and the files of one build that a pattern matches.

local DIR = "/tmp/shirudo-attach-labels/"
-- The build ID t3129 writes into the file built-a.
local BUILD = "9512711d8b820c749301e4109ee03871a32a8404"

function attach(input)
	return {
		links = {},
		labels = {
			{ path = DIR .. "server", bit = 0x1 },
			{ path = DIR .. "worker-*", bit = 0x2 },
			{ path = DIR .. "server", bit = 0x4 },
			{ path = DIR .. "denied", bit = 0x8 },
			{ path = DIR .. "absent", bit = 0x10 },
			{ path = DIR .. "built-*", bit = 0x20, build_id = BUILD },
		},
	}
end

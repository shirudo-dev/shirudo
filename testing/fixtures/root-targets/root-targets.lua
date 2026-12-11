-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The file t3122 and t5108 expect labeled, which the program of the
-- upatch probes as well.

function attach(input)
	return {
		links = {},
		labels = {
			{ path = "/usr/local/lib/shirudo-test/uprobe-target", bit = 0x100 },
		},
	}
end

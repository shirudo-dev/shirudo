-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- on_call and on_ret at fooFunc of the one build of uprobe-target.c that
-- the upatch was built for, in the file the tests copy to DIR/target. A
-- node may lack that file, so both links ask to be skipped. The .rodata
-- of the upatch has the build ID, the offset and DIR.
--
-- Three files are for the tests. While DIR/strict is a file with a build
-- ID, the plan has a link into DIR/wanted that does not ask to be
-- skipped. While DIR/mismatch is one, the plan has a link into it that
-- expects bytes no function starts with, and that link asks to be skipped
-- while DIR/lenient is one too.

local COOKIE = 42

function attach(input)
	local target = input.rodata.uprobe_plan_target
	local offset = target:u32(0)
	local build = target:cstring(4, 129)
	local DIR = target:cstring(133, 64)
	local links = {
		{
			program = "on_call", file = DIR .. "target", build_id = build,
			offset = offset, cookie = COOKIE, on_refusal = "skip",
		},
		{
			program = "on_ret", file = DIR .. "target", build_id = build,
			offset = offset, on_refusal = "skip",
		},
	}

	if shirudo.build_id(DIR .. "strict") then
		links[#links + 1] = {
			program = "on_call", file = DIR .. "wanted", build_id = build,
			offset = offset, cookie = COOKIE + 1,
		}
	end
	if shirudo.build_id(DIR .. "mismatch") then
		links[#links + 1] = {
			program = "on_call", file = DIR .. "mismatch", build_id = build,
			offset = offset, expect = string.rep("\0", 8),
			on_refusal = shirudo.build_id(DIR .. "lenient") and "skip" or "fail",
		}
	end
	return { links = links }
end

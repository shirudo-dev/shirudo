-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The servers the policy applies to. A task that executes one of the
-- files carries its bit, and so does every task it starts. A bit is one
-- of POLICY_SERVERS in tls-pqc-kex.bpf.c and has its name in
-- decoders/kex.lua.

local servers = {
	{ path = "/usr/sbin/apache2", bit = 0x1 },
	{ path = "/usr/sbin/nginx", bit = 0x4 },
}

function attach(input)
	return { links = {}, labels = servers }
end

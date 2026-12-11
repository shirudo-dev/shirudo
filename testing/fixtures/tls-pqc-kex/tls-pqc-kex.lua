-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The attach script t9115 builds tls-pqc-kex with: a copy of openssl
-- that serves as s_server, under the bit of nginx, which the decoder of
-- the counters names.

function attach(input)
	return {
		links = {},
		labels = { { path = "/tmp/shirudo-tls-pqc-kex/server", bit = 0x4 } },
	}
end

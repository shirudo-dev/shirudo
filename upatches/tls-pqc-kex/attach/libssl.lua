-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- The builds of libssl the probes of tls-pqc-kex can sit in. A build is
-- named by its GNU build ID and gives the file offsets of
-- ssl_security_default_callback() and ossl_statem_fatal(), the 32 bytes
-- the file holds at each, the distance from the callback's entry to its
-- ret, and offsetof(struct ssl_connection_st, server). README.md says
-- how to read them for another build.

libssl = {
	paths = { "/usr/lib/x86_64-linux-gnu/libssl.so.3" },
	builds = {
		-- Ubuntu libssl3t64 3.5.5-1ubuntu3.7, x86-64
		["9512711d8b820c749301e4109ee03871a32a8404"] = {
			security_callback = 0x35920,
			security_callback_bytes =
				"f30f1efa554889e541574589c7415641554189cd41544189d4488d55c4534889",
			statem_fatal = 0xbaa40,
			statem_fatal_bytes =
				"f30f1efa554889e541544189f489d6534889ca4889fb4881ecd00000004c8985",
			callback_ret = 0x8b,
			connection_server = 0x78,
		},
		-- Ubuntu libssl3t64 3.5.5-1ubuntu3.8, x86-64
		["4c487b8b84eb5ad27969aa0c9a49bf58b9730e84"] = {
			security_callback = 0x35920,
			security_callback_bytes =
				"f30f1efa554889e541574589c7415641554189cd41544189d4488d55c4534889",
			statem_fatal = 0xbabc0,
			statem_fatal_bytes =
				"f30f1efa554889e541544189f489d6534889ca4889fb4881ecd00000004c8985",
			callback_ret = 0x8b,
			connection_server = 0x78,
		},
	},
}

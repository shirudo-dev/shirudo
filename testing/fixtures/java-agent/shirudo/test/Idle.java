// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package shirudo.test;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;

/*
 * A shield that changes nothing: it says on stderr which release of the
 * jar it is, the text of the jar's entry "release", when the agent
 * installs it and when it uninstalls it.
 */
public final class Idle implements Shield {
	private String release;

	private static String release() throws Exception {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		byte[] buf = new byte[64];
		int n;

		try (InputStream in = Idle.class.getResourceAsStream("/release")) {
			while ((n = in.read(buf)) > 0)
				out.write(buf, 0, n);
		}
		return out.toString("UTF-8").trim();
	}

	@Override
	public void install(Context ctx) throws Exception {
		release = release();
		System.err.println("idle shield " + release + " installed");
	}

	@Override
	public void uninstall() {
		System.err.println("idle shield " + release + " uninstalled");
	}
}

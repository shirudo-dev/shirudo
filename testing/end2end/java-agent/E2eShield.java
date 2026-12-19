// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package shirudo.e2e;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;

/*
 * The Java shield of the end-to-end test: java-agent installs it in every
 * JVM the options reach, and it says so under the name it was loaded as,
 * which t9105 looks for.
 */
public final class E2eShield implements Shield {
	@Override
	public void install(Context ctx) {
		System.err.println("shirudo-e2e-shield: " + ctx.name() + " installed");
	}

	@Override
	public void uninstall() {
	}
}

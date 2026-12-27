// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.xxeguard;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;
import java.util.Properties;

/*
 * Has the XML parsers of the JDK refuse to fetch an external DTD or entity,
 * the step an XML external entity injection needs: sets the system property
 * they take the allowed protocols from to the empty list, when nothing has
 * set it. Rewrites no class.
 */
public final class XxeGuard implements Shield {
	private static final String PROPERTY = "javax.xml.accessExternalDTD";

	/*
	 * A String object that only this shield puts there: by its identity
	 * uninstall() tells it from an equal value the application set.
	 */
	private final String none = new String("");
	/* The system properties that install() put it in. */
	private Properties table;

	/*
	 * Another value on the command line or from the application is theirs to
	 * decide, and leaves the JVM unguarded: throw, because the agent counts
	 * a shield that returns as installed.
	 */
	@Override
	public void install(Context ctx) {
		Properties now = System.getProperties();
		/* Also finds a value among the defaults of the table. */
		Object set = now.getProperty(PROPERTY);

		if (set == null) {
			table = now;
			/* One step, so that a value the application sets meanwhile stays. */
			set = now.putIfAbsent(PROPERTY, none);
		}
		if (set != null && !set.equals(""))
			throw new IllegalStateException(PROPERTY + " is already set to \"" + set
							+ "\"; the JVM is not guarded");
	}

	/*
	 * Also runs after install() threw. The application may have replaced the
	 * system properties since, by a copy or by a table with the old one as
	 * its defaults: looks in both. The old one first, because a security
	 * manager may refuse the call for the other.
	 */
	@Override
	public void uninstall() {
		if (table != null)
			remove(table);
		remove(System.getProperties());
	}

	private void remove(Properties from) {
		from.computeIfPresent(PROPERTY, (key, value) -> value == none ? null : value);
	}
}

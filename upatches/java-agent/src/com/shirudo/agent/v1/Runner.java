// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.v1;

/*
 * Runs a Java agent of Shirudo-Agent-Version 1 from its premain and its
 * agentmain. shirudo hands the agent the options "1:<key>=<value>": the
 * system property to set once the agent is installed, which tells shirudo
 * that the agent runs in this JVM and from which upatch. The value ends at
 * the first comma, and what follows it is the install's: shirudo writes
 * nothing there.
 *
 * Every agent compiles this source into its jar. Agent jars share one class
 * path, so a JVM takes the class from the first of them it loads: the
 * package carries the version, and a jar of a later one brings its own.
 */
public final class Runner {
	public static final int VERSION = 1;

	private static final String PREFIX = VERSION + ":";

	/*
	 * What the agent installs in the JVM. Its options are what follows the
	 * first comma of the property's value, or null where there is no comma
	 * or no text after it.
	 */
	public interface Install {
		void run(String options) throws Exception;
	}

	private Runner() {
	}

	/* What shirudo handed the agent. */
	private static final class Options {
		/* The property to set, or a null key for options that are null. */
		final String key;
		final String value;
		/* What follows the value's comma, or null for no comma or no text. */
		final String install;

		Options(String key, String value, String install) {
			this.key = key;
			this.value = value;
			this.install = install;
		}

		void installed() {
			if (key != null)
				System.setProperty(key, value);
		}
	}

	/* Options that are null are those of a -javaagent written by hand. */
	private static Options parse(String options) {
		if (options == null)
			return new Options(null, null, null);

		int sep = options.indexOf('=');

		if (!options.startsWith(PREFIX) || sep <= PREFIX.length())
			throw new IllegalArgumentException("options are not of Shirudo-Agent-Version "
							   + VERSION + ": " + options);

		String key = options.substring(PREFIX.length(), sep);
		int end = options.indexOf(',', sep);

		if (end < 0)
			return new Options(key, options.substring(sep + 1), null);

		String install = end + 1 == options.length() ? null : options.substring(end + 1);

		return new Options(key, options.substring(sep + 1, end), install);
	}

	/*
	 * For the agent's premain. An exception from premain ends the JVM, so
	 * none leaves here: options of another version and a failed install
	 * are said under name, and the JVM starts without the agent and
	 * without its property.
	 */
	public static void premain(String name, String options, Install install) {
		Options parsed;

		try {
			parsed = parse(options);
		} catch (IllegalArgumentException refused) {
			System.err.println(name + ": " + refused.getMessage());
			return;
		}
		try {
			install.run(parsed.install);
		} catch (Throwable failed) {
			System.err.println(name + ": not installed: " + failed);
			return;
		}
		parsed.installed();
	}

	/*
	 * For the agent's agentmain. Options of another version and a failed
	 * install throw, which the JVM answers to whoever asked it to load
	 * the agent.
	 */
	public static void agentmain(String options, Install install) throws Exception {
		Options parsed = parse(options);

		install.run(parsed.install);
		parsed.installed();
	}
}

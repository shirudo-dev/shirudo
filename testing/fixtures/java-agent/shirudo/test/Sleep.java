// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package shirudo.test;

/*
 * The main class of the shield's jar: a JVM that sleeps, to watch and to
 * attach to, for the seconds its argument gives or ten minutes.
 */
public final class Sleep {
	private Sleep() {
	}

	public static void main(String[] args) throws Exception {
		long seconds = args.length > 0 ? Long.parseLong(args[0]) : 600;

		System.err.println("ready");
		Thread.sleep(seconds * 1000);
	}
}

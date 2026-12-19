// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package shirudo.test;

/* The main class of the shield's jar: a JVM that sleeps ten minutes, to watch and to attach to. */
public final class Sleep {
	private Sleep() {
	}

	public static void main(String[] args) throws Exception {
		System.err.println("ready");
		Thread.sleep(600000);
	}
}

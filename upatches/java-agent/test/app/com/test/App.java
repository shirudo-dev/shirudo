// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.test;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;

/*
 * Answers one line on stdout for each command on stdin:
 *
 *	greet	what Greeter.greet() returns
 *	prop K	System.getProperty(K), or "null"
 *	steal	what application code gets from ShirudoHooks: claim() and a bind
 */
public final class App {
	private App() {
	}

	public static void main(String[] args) throws Exception {
		BufferedReader in = new BufferedReader(new InputStreamReader(System.in));

		System.out.println("ready");
		for (String line; (line = in.readLine()) != null;) {
			if (line.equals("greet"))
				System.out.println(Greeter.greet());
			else if (line.startsWith("prop "))
				System.out.println(System.getProperty(line.substring(5)));
			else if (line.equals("steal"))
				System.out.println(steal());
			else
				System.out.println("unknown " + line);
		}
	}

	private static String steal() {
		Class<?> hooks;

		try {
			hooks = Class.forName("com.shirudo.agent.hooks.v1.ShirudoHooks");
		} catch (ClassNotFoundException e) {
			return "no-hooks";
		}
		try {
			Object cap = hooks.getMethod("claim").invoke(null);
			MethodHandle h = MethodHandles.constant(String.class, "stolen");

			h = MethodHandles.dropArguments(h, 0, String.class);
			try {
				hooks.getMethod("bind", Object.class, int.class, MethodHandle.class)
					.invoke(null, new Object(), 0, h);
				return "claim=" + cap + " bind=allowed";
			} catch (java.lang.reflect.InvocationTargetException e) {
				return "claim=" + cap + " bind=" + e.getCause().getClass().getSimpleName();
			}
		} catch (Exception e) {
			return "error " + e;
		}
	}
}

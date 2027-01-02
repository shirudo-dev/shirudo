// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.test;

/* The class the test shield rewrites: greet() returns through a hook while it is installed. */
public final class Greeter {
	private Greeter() {
	}

	public static String greet() {
		return "hello";
	}
}

// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.hooks;

import com.shirudo.agent.hooks.v1.ShirudoHooks;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;

/*
 * The slot of a key a shield registers again, as its next release does:
 * prints what the slot holds after each step, one word per line.
 */
public final class HooksCheck {
	private HooksCheck() {
	}

	static String first() {
		return "first";
	}

	static String second() {
		return "second";
	}

	static String shield() {
		return "shield";
	}

	private static MethodHandle named(String name) throws Exception {
		return MethodHandles.lookup().findStatic(HooksCheck.class, name,
							 MethodType.methodType(String.class));
	}

	private static void say(int slot) throws Throwable {
		System.out.println((String) ShirudoHooks.handle(slot).invokeExact());
	}

	public static void main(String[] args) throws Throwable {
		Object cap = ShirudoHooks.claim();
		int slot = ShirudoHooks.register(cap, "key", named("first"));

		say(slot);
		ShirudoHooks.bind(cap, slot, named("shield"));
		ShirudoHooks.unbind(cap, slot);
		say(slot);
		if (ShirudoHooks.register(cap, "key", named("second")) != slot)
			throw new IllegalStateException("the key moved to another slot");
		say(slot);
		ShirudoHooks.bind(cap, slot, named("shield"));
		say(slot);
		if (ShirudoHooks.register(cap, "key", named("first")) != slot)
			throw new IllegalStateException("the key moved to another slot");
		say(slot);
		ShirudoHooks.unbind(cap, slot);
		say(slot);
	}
}

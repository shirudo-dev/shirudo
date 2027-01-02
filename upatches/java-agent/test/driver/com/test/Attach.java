// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.test;

import com.sun.tools.attach.AgentLoadException;
import com.sun.tools.attach.VirtualMachine;

/* java Attach <pid> <jar> <options>: what shirudo's attach does, through the JDK. Exit 1 when the agent failed. */
public final class Attach {
	private Attach() {
	}

	public static void main(String[] args) throws Exception {
		VirtualMachine vm = VirtualMachine.attach(args[0]);

		try {
			vm.loadAgent(args[1], args[2]);
		} catch (AgentLoadException e) {
			System.err.println("agent failed: " + e.getMessage());
			System.exit(1);
		} finally {
			vm.detach();
		}
	}
}

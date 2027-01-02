// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.test;

import java.lang.instrument.Instrumentation;

/* A second agent, as another vendor's would be: it retransforms the class its options name and changes nothing. */
public final class Retransformer {
	private Retransformer() {
	}

	public static void agentmain(String options, Instrumentation inst) throws Exception {
		inst.retransformClasses(Class.forName(options));
	}
}

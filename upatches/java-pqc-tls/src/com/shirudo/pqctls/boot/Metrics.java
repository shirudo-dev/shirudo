// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.boot;

import java.io.File;

/* The bootstrap loader makes these reports available to rewritten java.base code. */
public final class Metrics {
	private static final String PREFIX = "/.shirudo-m/v2/";
	private static volatile String nonce;
	private static boolean attached;
	private static boolean strict;

	private Metrics() {
	}

	public static synchronized void installed(boolean liveAttach, boolean strictMode, String value) {
		attached = liveAttach;
		strict = strictMode;
		if (value != null)
			register(value);
	}

	public static synchronized void register(String value) {
		boolean first = nonce == null;

		nonce = value;
		count("pqctls.enroll", 1);
		if (first) {
			count(attached ? "pqctls.agent_attached" : "pqctls.agent_loaded", 1);
			gauge("pqctls.mode_strict", strict ? 1 : 0);
		}
	}

	public static void count(String name, long n) {
		report('c', name, n);
	}

	public static void gauge(String name, long n) {
		report('g', name, n);
	}

	private static void report(char kind, String name, long n) {
		String token = nonce;

		if (token == null)
			return;
		try {
			new File(PREFIX + kind + "/" + token + "/" + name + "/" + n).exists();
		} catch (RuntimeException e) {
			/* A report is never worth failing the application for. */
		}
	}
}

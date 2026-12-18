// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.pqctls.boot;

import java.io.File;

/*
 * Reports to the metrics-bridge upatch, which counts a stat() of a path that
 * never exists, for the key of MetricsKey. A JVM on a node without the
 * upatch gets ENOENT and nothing else happens, so a report costs one
 * system call and never changes what the application sees. An agent built
 * without a key makes no call. Rides on the bootstrap class path with
 * Redirect and uses nothing but java.base.
 */
public final class Metrics {
	private static final String PREFIX = "/.shirudo-m/v1/";

	private Metrics() {
	}

	public static void count(String name, long n) {
		report('c', name, n);
	}

	public static void gauge(String name, long n) {
		report('g', name, n);
	}

	private static void report(char kind, String name, long n) {
		if (MetricsKey.KEY.isEmpty())
			return;
		try {
			new File(PREFIX + kind + "/" + MetricsKey.KEY + "/" + name + "/" + n).exists();
		} catch (RuntimeException e) {
			/* A report is never worth failing the application for. */
		}
	}
}

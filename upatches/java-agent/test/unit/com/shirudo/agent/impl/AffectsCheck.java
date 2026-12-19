// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.agent.impl;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.List;

/*
 * Reads lines of "<java.version>|<Shirudo-Shield-Affects>" on stdin and
 * answers each with "in", "out", "bad" when the value is not of the form,
 * or "unread" when the version is not.
 */
public final class AffectsCheck {
	private AffectsCheck() {
	}

	public static void main(String[] args) throws Exception {
		BufferedReader in = new BufferedReader(new InputStreamReader(System.in, "UTF-8"));

		for (String line; (line = in.readLine()) != null;) {
			int bar = line.indexOf('|');
			List<int[][]> ranges = Affects.parse(line.substring(bar + 1));
			int[] version = Affects.version(line.substring(0, bar));

			if (ranges == null)
				System.out.println("bad");
			else if (version == null)
				System.out.println("unread");
			else
				System.out.println(Affects.within(ranges, version) ? "in" : "out");
		}
	}
}

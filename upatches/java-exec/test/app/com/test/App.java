// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;

/*
 * Stands for an application that starts a shell, and answers the commands
 * on its stdin: "chain" and "single", which run a command string with and
 * without a second command in it, and "prop <name>".
 */
public final class App {
	private App() {
	}

	private static String sh(String script) throws Exception {
		try {
			return new ProcessBuilder("sh", "-c", script).start().waitFor() == 0 ? "ran" : "failed";
		} catch (IOException e) {
			return e.getMessage().startsWith("java-exec guard refused") ? "refused" : e.toString();
		}
	}

	private static String answer(String[] command) throws Exception {
		switch (command[0]) {
		case "chain":
			return sh("echo a; echo b");
		case "single":
			return sh("echo a 2>&1");
		case "prop":
			return String.valueOf(System.getProperty(command[1]));
		default:
			return "unknown command";
		}
	}

	public static void main(String[] args) throws Exception {
		BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
		String line;

		System.out.println("ready");
		while ((line = in.readLine()) != null)
			System.out.println("= " + answer(line.split(" ")));
	}
}

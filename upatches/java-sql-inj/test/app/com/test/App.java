// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.test;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.sql.Connection;
import java.sql.Statement;

/*
 * Stands for an application with a JDBC driver, and answers the commands
 * on its stdin: "load <class>", "query", "benign", "batch", "prepare" and
 * "prop <name>". run-tests.sh writes the class Broken beside it.
 */
public final class App {
	private static final String INJECTED = "SELECT * FROM users WHERE name = 'a' OR 1=1";

	/* A driver class needs no instance: the shield rewrites its static methods too. */
	abstract static class Driver implements Statement {
		static String executeText(String sql) {
			return "ran";
		}

		static String addBatch(String sql, int unused) {
			return "ran";
		}
	}

	abstract static class Link implements Connection {
		static String prepareStatement(String sql, String unused) {
			return "ran";
		}
	}

	private interface Call {
		String run(String sql);
	}

	private App() {
	}

	private static String run(Call call, String sql) {
		try {
			return call.run(sql);
		} catch (SecurityException e) {
			return "blocked";
		}
	}

	private static String answer(String[] command) throws Exception {
		switch (command[0]) {
		case "load":
			return Class.forName("com.test." + command[1]).getSimpleName();
		case "query":
			return run(Driver::executeText, INJECTED);
		case "benign":
			return run(Driver::executeText, "SELECT * FROM items WHERE name = 'A OR 1=1 sale'");
		case "batch":
			return run(sql -> Driver.addBatch(sql, 0), INJECTED);
		case "prepare":
			return run(sql -> Link.prepareStatement(sql, ""), INJECTED);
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

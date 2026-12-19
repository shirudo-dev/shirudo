// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.impl;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/*
 * The index shirudo writes next to the agent jar, the shields loaded on
 * the target:
 *
 *	shirudo-java-index 1
 *	agent <payload>
 *	shield <name> <payload>
 *	...
 *
 * One line each, payloads in lowercase hex, shields in name order.
 */
final class Index {
	static final String FILE = "index";
	private static final String HEADER = "shirudo-java-index 1";
	private static final int MAX = 1 << 20;

	/* The SHA-256 of the file, in lowercase hex. */
	final String digest;
	final String agentPayload;
	/* Shield name to payload. */
	final Map<String, String> shields;

	private Index(String digest, String agentPayload, Map<String, String> shields) {
		this.digest = digest;
		this.agentPayload = agentPayload;
		this.shields = shields;
	}

	static Index read(Path dir) throws IOException {
		Path file = dir.resolve(FILE);

		if (Files.size(file) > MAX)
			throw new IOException(file + " is larger than " + MAX + " bytes");

		byte[] bytes = Files.readAllBytes(file);

		return parse(bytes, hex(sha256(bytes)));
	}

	static Index parse(byte[] bytes, String digest) throws IOException {
		String[] lines = new String(bytes, StandardCharsets.US_ASCII).split("\n", -1);
		Map<String, String> shields = new LinkedHashMap<>();
		String agent = null;

		if (lines.length < 2 || !lines[0].equals(HEADER) || !lines[lines.length - 1].isEmpty())
			throw new IOException("not a shirudo Java index");
		for (int i = 1; i < lines.length - 1; i++) {
			String[] f = lines[i].split(" ", -1);

			if (f.length == 2 && f[0].equals("agent") && agent == null && payload(f[1]))
				agent = f[1];
			else if (f.length == 3 && f[0].equals("shield") && name(f[1]) && payload(f[2])
				 && shields.put(f[1], f[2]) == null)
				continue;
			else
				throw new IOException("index line " + (i + 1) + " is malformed");
		}
		if (agent == null)
			throw new IOException("the index names no agent");
		return new Index(digest, agent, Collections.unmodifiableMap(shields));
	}

	private static boolean payload(String s) {
		return s.matches("[0-9a-f]{64}");
	}

	/* A upatch name as upatch_name_valid() takes one: never a path. */
	static boolean name(String s) {
		return s.matches("[A-Za-z0-9_-][A-Za-z0-9._-]{0,254}");
	}

	static byte[] sha256(byte[] b) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(b);
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException(e);
		}
	}

	static String hex(byte[] b) {
		StringBuilder s = new StringBuilder(2 * b.length);

		for (byte x : b)
			s.append(Character.forDigit((x >> 4) & 0xf, 16)).append(Character.forDigit(x & 0xf, 16));
		return s.toString();
	}
}

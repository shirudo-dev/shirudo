// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.agent.impl;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/*
 * Feeds the agent's readers of what shirudo and a shield's manifest give
 * it inputs drawn from a seeded random source, valid ones and ones cut,
 * spliced and with bytes changed, and checks each against a reading of
 * its own:
 *
 * - Index.parse() refuses an index with an IOException alone, and takes
 *   exactly what a line-by-line reading takes, with the same agent and
 *   the shields in their order, and holds a shield back from a JVM that
 *   started up to the tick its line gives and from no other;
 * - StartTime.parse() finds the start behind any process name, and never
 *   throws;
 * - Affects.parse() and Affects.version() never throw, a list of ranges
 *   they take has ends of one to four numbers, the first 8 or more, and
 *   no low end above its high end, and written out again reads the same;
 * - the stub's digestOf() takes options of the form 2:shirudo.agent=
 *   and 64 lowercase hex digits, and refuses every other with an
 *   IllegalArgumentException.
 *
 *	java ... com.shirudo.agent.impl.ReadersFuzz <seed> <inputs>
 *
 * Prints "ok <inputs>" and exits 0, or prints the first input that broke
 * a property and exits 1.
 */
public final class ReadersFuzz {
	private static final String HEADER = "shirudo-java-index 1";
	private static final String HEX = "0123456789abcdef";
	private static final String NAME_CHARS =
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-";
	private static final String NOISE = " \n\t\r./=_-:aAf0g\u00e9\u0000";

	private final Random rnd;

	private ReadersFuzz(long seed) {
		rnd = new Random(seed);
	}

	public static void main(String[] args) throws Exception {
		long seed = Long.parseLong(args[0]);
		int inputs = Integer.parseInt(args[1]);
		ReadersFuzz f = new ReadersFuzz(seed);
		Method digestOf = Class.forName("com.shirudo.agent.Stub")
			.getDeclaredMethod("digestOf", String.class);

		digestOf.setAccessible(true);
		for (int i = 0; i < inputs; i++) {
			f.index();
			f.startTime();
			f.affects();
			f.options(digestOf);
		}
		System.out.println("ok " + inputs);
	}

	private static void broke(String what, Object input) {
		System.out.println("not ok - " + what + ": " + input);
		System.exit(1);
	}

	private String hex64() {
		StringBuilder s = new StringBuilder(64);

		for (int i = 0; i < 64; i++)
			s.append(HEX.charAt(rnd.nextInt(16)));
		return s.toString();
	}

	private String name() {
		int len = rnd.nextInt(8) == 0 ? 254 + rnd.nextInt(3) : 1 + rnd.nextInt(12);
		StringBuilder s = new StringBuilder(len);

		for (int i = 0; i < len; i++)
			s.append(NAME_CHARS.charAt(rnd.nextInt(NAME_CHARS.length())));
		return s.toString();
	}

	/* Most often a tick as the index takes it, of 1 to 18 digits. */
	private String tick() {
		int len = 1 + rnd.nextInt(rnd.nextInt(8) == 0 ? 20 : 18);
		StringBuilder s = new StringBuilder(len);

		for (int i = 0; i < len; i++)
			s.append((char) ('0' + rnd.nextInt(10)));
		return s.toString();
	}

	private static boolean tickOk(String s) {
		if (s.isEmpty() || s.length() > 18 || s.charAt(0) == '0')
			return false;
		for (int i = 0; i < s.length(); i++)
			if (s.charAt(i) < '0' || s.charAt(i) > '9')
				return false;
		return true;
	}

	/* A valid index, then most often changed. */
	private byte[] indexInput() {
		StringBuilder s = new StringBuilder(HEADER).append('\n');
		int n = rnd.nextInt(5);

		s.append("agent ").append(hex64()).append('\n');
		for (int i = 0; i < n; i++)
			s.append("shield ").append(name()).append(' ').append(hex64())
				.append(rnd.nextInt(3) == 0 ? " " + tick() : "").append('\n');
		return mutate(s.toString().getBytes(StandardCharsets.UTF_8));
	}

	private byte[] mutate(byte[] b) {
		int edits = rnd.nextInt(4);

		for (int e = 0; e < edits && b.length > 0; e++) {
			int at = rnd.nextInt(b.length);

			switch (rnd.nextInt(5)) {
			case 0: /* change a byte */
				b[at] = (byte) NOISE.charAt(rnd.nextInt(NOISE.length()));
				break;
			case 1: /* drop a byte */
				b = concat(Arrays.copyOf(b, at), Arrays.copyOfRange(b, at + 1, b.length));
				break;
			case 2: /* cut */
				b = Arrays.copyOf(b, at);
				break;
			case 3: /* repeat a part */
				int end = at + rnd.nextInt(b.length - at + 1);

				b = concat(Arrays.copyOf(b, end), Arrays.copyOfRange(b, at, b.length));
				break;
			default: /* a byte outside ASCII */
				b[at] = (byte) (0x80 | rnd.nextInt(0x80));
				break;
			}
		}
		return b;
	}

	private static byte[] concat(byte[] a, byte[] b) {
		byte[] c = Arrays.copyOf(a, a.length + b.length);

		System.arraycopy(b, 0, c, a.length, b.length);
		return c;
	}

	private static boolean payload(String s) {
		if (s.length() != 64)
			return false;
		for (int i = 0; i < 64; i++)
			if (HEX.indexOf(s.charAt(i)) < 0)
				return false;
		return true;
	}

	private static boolean nameOk(String s) {
		if (s.isEmpty() || s.length() > 255 || s.charAt(0) == '.')
			return false;
		for (int i = 0; i < s.length(); i++)
			if (NAME_CHARS.indexOf(s.charAt(i)) < 0)
				return false;
		return true;
	}

	/* The index as a line-by-line reading takes it, or null. */
	private static Object[] readIndex(byte[] b) {
		for (byte x : b)
			if ((x & 0x80) != 0)
				return null;

		String text = new String(b, StandardCharsets.US_ASCII);

		if (!text.startsWith(HEADER + "\n") || !text.endsWith("\n"))
			return null;

		String agent = null;
		Map<String, String> shields = new LinkedHashMap<>();
		Map<String, Long> held = new LinkedHashMap<>();
		int at = HEADER.length() + 1;

		while (at < text.length()) {
			int nl = text.indexOf('\n', at);
			String line = text.substring(at, nl);
			String[] f = line.split(" ", -1);

			at = nl + 1;
			if (f.length == 2 && f[0].equals("agent") && agent == null && payload(f[1]))
				agent = f[1];
			else if (f.length == 3 && f[0].equals("shield") && nameOk(f[1]) && payload(f[2])
				 && !shields.containsKey(f[1]))
				shields.put(f[1], f[2]);
			else if (f.length == 4 && f[0].equals("shield") && nameOk(f[1]) && payload(f[2])
				 && !shields.containsKey(f[1]) && tickOk(f[3])) {
				shields.put(f[1], f[2]);
				held.put(f[1], Long.parseLong(f[3]));
			} else
				return null;
		}
		return agent == null ? null : new Object[] { agent, shields, held };
	}

	private void index() {
		byte[] in = indexInput();
		Object[] want = readIndex(in);
		Index got = null;

		try {
			got = Index.parse(in, "digest");
		} catch (IOException e) {
			got = null;
		} catch (RuntimeException e) {
			broke("Index.parse() threw " + e, show(in));
		}
		if ((got == null) != (want == null))
			broke("Index.parse() " + (got == null ? "refused" : "took") + " an index", show(in));
		if (got == null || want == null)
			return;
		if (!got.agentPayload.equals(want[0]))
			broke("Index.parse() read another agent", show(in));
		if (!new ArrayList<>(got.shields.entrySet()).equals(
			new ArrayList<>(((Map<?, ?>) want[1]).entrySet())))
			broke("Index.parse() read other shields or another order", show(in));
		for (String name : got.shields.keySet()) {
			Long at = (Long) ((Map<?, ?>) want[2]).get(name);

			if (at == null ? got.heldFrom(name, StartTime.UNKNOWN)
			    : !got.heldFrom(name, at) || !got.heldFrom(name, StartTime.UNKNOWN)
			      || got.heldFrom(name, at + 1))
				broke("Index.heldFrom() of " + name, show(in));
		}
	}

	/* A line of /proc/<pid>/stat, whose process may be called anything of up to 15 bytes. */
	private void startTime() {
		StringBuilder s = new StringBuilder("4711 (");
		long want = rnd.nextInt(Integer.MAX_VALUE);
		int len = rnd.nextInt(16);

		for (int i = 0; i < len; i++)
			s.append(") (S1".charAt(rnd.nextInt(5)));
		s.append(") S");
		for (int field = 4; field <= 52; field++)
			s.append(' ').append(field == 22 ? want : rnd.nextInt(1000) - 1);

		String line = s.append('\n').toString();

		if (StartTime.parse(line) != want)
			broke("StartTime.parse() read another start", line);
		StartTime.parse(line.substring(0, rnd.nextInt(line.length())));
	}

	private String version() {
		int parts = 1 + rnd.nextInt(rnd.nextInt(6) == 0 ? 6 : 4);
		StringBuilder s = new StringBuilder();

		for (int i = 0; i < parts; i++) {
			if (i > 0)
				s.append('.');
			s.append(i == 0 ? 5 + rnd.nextInt(25) : rnd.nextInt(rnd.nextInt(8) == 0 ? 2000000000 : 20));
		}
		return s.toString();
	}

	private String affectsInput() {
		StringBuilder s = new StringBuilder();
		int n = 1 + rnd.nextInt(3);

		for (int i = 0; i < n; i++) {
			if (i > 0)
				s.append(rnd.nextInt(4) == 0 ? "  " : " ");
			switch (rnd.nextInt(3)) {
			case 0:
				s.append(version()).append("..");
				break;
			case 1:
				s.append("..").append(version());
				break;
			default:
				s.append(version()).append("..").append(version());
				break;
			}
		}
		return new String(mutate(s.toString().getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8);
	}

	private static String end(int[] e) {
		StringBuilder s = new StringBuilder();

		for (int i = 0; e != null && i < e.length; i++)
			s.append(i > 0 ? "." : "").append(e[i]);
		return s.toString();
	}

	private static boolean endOk(int[] e) {
		if (e.length < 1 || e.length > 4 || e[0] < 8)
			return false;
		for (int x : e)
			if (x < 0)
				return false;
		return true;
	}

	private static int compare(int[] a, int[] b, int n) {
		for (int i = 0; i < n; i++) {
			int x = i < a.length ? a[i] : 0;

			if (x != b[i])
				return x < b[i] ? -1 : 1;
		}
		return 0;
	}

	private void affects() {
		String in = affectsInput();
		String jv = rnd.nextBoolean() ? version() : "1.8.0_" + rnd.nextInt(500);
		List<int[][]> ranges = null;
		int[] v = null;

		try {
			ranges = Affects.parse(in);
			v = Affects.version(rnd.nextInt(10) == 0 ? in : jv);
			if (ranges != null && v != null)
				Affects.within(ranges, v);
		} catch (RuntimeException e) {
			broke("Affects threw " + e, in);
		}
		if (ranges == null)
			return;

		StringBuilder again = new StringBuilder();

		for (int[][] r : ranges) {
			if (r[0] == null && r[1] == null)
				broke("a range without an end", in);
			if ((r[0] != null && !endOk(r[0])) || (r[1] != null && !endOk(r[1])))
				broke("a range end out of the form", in);
			if (r[0] != null && r[1] != null && compare(r[0], r[1], Math.min(r[0].length, r[1].length)) > 0)
				broke("a low end above its high end", in);
			again.append(again.length() > 0 ? " " : "").append(end(r[0])).append("..").append(end(r[1]));
		}

		List<int[][]> back = Affects.parse(again.toString());

		if (back == null || back.size() != ranges.size())
			broke("the ranges written out read otherwise", in);
		for (int i = 0; i < ranges.size(); i++)
			for (int j = 0; j < 2; j++)
				if (!Arrays.equals(ranges.get(i)[j], back.get(i)[j]))
					broke("the ranges written out read otherwise", in);
	}

	private void options(Method digestOf) throws Exception {
		String digest = hex64();
		String in;

		switch (rnd.nextInt(4)) {
		case 0:
			in = "";
			break;
		case 1:
			in = "2:shirudo.agent=" + digest;
			break;
		default:
			in = new String(mutate(("2:shirudo.agent=" + digest).getBytes(StandardCharsets.UTF_8)),
					StandardCharsets.UTF_8);
			break;
		}

		boolean valid = in.startsWith("2:shirudo.agent=") && payload(in.substring(16));
		Object got;

		try {
			got = digestOf.invoke(null, in);
		} catch (InvocationTargetException e) {
			if (!(e.getCause() instanceof IllegalArgumentException))
				broke("digestOf() threw " + e.getCause(), in);
			if (valid || in.isEmpty())
				broke("digestOf() refused options", in);
			return;
		}
		if (in.isEmpty() ? got != null : !valid || !in.substring(16).equals(got))
			broke("digestOf() took options", in);
	}

	private static String show(byte[] b) {
		StringBuilder s = new StringBuilder();

		for (byte x : b)
			s.append(x >= 0x20 && x < 0x7f && x != '\\' ? String.valueOf((char) x)
				 : String.format("\\x%02x", x & 0xff));
		return s.toString();
	}
}

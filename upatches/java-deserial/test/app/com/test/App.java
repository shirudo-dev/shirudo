// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.test;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStreamReader;
import java.io.InvalidClassException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.util.ArrayList;
import java.util.List;
import org.apache.commons.collections.functors.InvokerTransformer;

/*
 * Stands for an application that deserializes requests, and answers the
 * commands on its stdin: "gadget" and "plain", which read an object back,
 * "filtered", which reads the gadget through a stream with its own filter,
 * and "prop <name>". The gadget is a stub with the name of one.
 */
public final class App {
	private App() {
	}

	private static String read(Object object, ObjectInputFilter filter) throws Exception {
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();

		try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
			out.writeObject(object);
		}
		try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
			if (filter != null)
				in.setObjectInputFilter(filter);
			in.readObject();
			return "read";
		} catch (InvalidClassException e) {
			return "refused";
		}
	}

	private static String answer(String[] command) throws Exception {
		switch (command[0]) {
		case "gadget":
			return read(new InvokerTransformer(), null);
		case "plain":
			return read(new ArrayList<>(List.of(1, 2, 3)), null);
		case "filtered":
			return read(new InvokerTransformer(), info -> ObjectInputFilter.Status.UNDECIDED);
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

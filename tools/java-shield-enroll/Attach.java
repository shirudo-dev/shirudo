// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

import com.sun.tools.attach.VirtualMachine;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

final class Attach {
	public static void main(String[] args) throws Exception {
		BufferedReader input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
		String nonce = input.readLine();

		if (nonce == null || !nonce.matches("[0-9a-f]{32}"))
			throw new IllegalArgumentException("invalid metrics nonce");

		VirtualMachine jvm = VirtualMachine.attach(args[0]);
		try {
			jvm.loadAgent(args[1], "metrics-nonce=" + nonce);
		} finally {
			jvm.detach();
		}
	}
}

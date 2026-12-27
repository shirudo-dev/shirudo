// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.test;

import java.io.BufferedReader;
import java.io.InputStreamReader;

/*
 * Answers the commands on its stdin: "prop <name>", and those of Decodes,
 * which it loads with the first of them, so that it runs without
 * java.beans too.
 */
public final class App {
    private App() {
    }

    public static void main(String[] args) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        String line;

        System.out.println("ready");
        while ((line = in.readLine()) != null) {
            String[] command = line.split(" ");
            String answer;

            try {
                answer = command[0].equals("prop") ? System.getProperty(command[1]) : Decodes.answer(command[0]);
            } catch (Throwable t) {
                answer = "threw " + t;
            }
            System.out.println("= " + answer);
        }
        System.exit(0);
    }
}

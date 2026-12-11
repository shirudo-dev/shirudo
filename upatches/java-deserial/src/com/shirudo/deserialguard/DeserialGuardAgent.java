// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.deserialguard;

import java.lang.instrument.Instrumentation;

/**
 * The agent's entry point, built for release 8 so that every JVM the
 * JAVA_TOOL_OPTIONS of shirudo reach can load it. A JVM fails to start when
 * the premain of a -javaagent throws, and the guard needs the
 * java.io.ObjectInputFilter of release 9: on an older JVM this class says so
 * and returns, and the JVM runs without the guard instead of not at all.
 */
public final class DeserialGuardAgent {
    static final int RELEASE = 9;

    private DeserialGuardAgent() {}

    /** -javaagent entry: applies the guard as the JVM starts, and never stops the JVM. */
    public static void premain(String args, Instrumentation instrumentation) {
        try {
            install();
        } catch (Throwable t) {
            System.err.println("Deserialization guard not installed: " + t);
        }
    }

    /**
     * Dynamic-attach entry: applies the guard to a running JVM, or fails the
     * attach, so that java -jar java-deserial.jar exits non-zero.
     */
    public static void agentmain(String args, Instrumentation instrumentation) throws Exception {
        if (!install()) throw new IllegalStateException("Deserialization guard not installed");
    }

    /** The feature release of this JVM: 8 for "1.8", 17 for "17". */
    static int release() {
        String spec = System.getProperty("java.specification.version", "0");
        if (spec.startsWith("1.")) spec = spec.substring(2);
        try {
            return Integer.parseInt(spec);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /** Whether the guard is in this JVM; the reason it is not is printed. */
    private static boolean install() throws Exception {
        int release = release();
        if (release < RELEASE) {
            System.err.println("Deserialization guard not installed: it needs a JVM of release "
                    + RELEASE + " or newer, this one is " + release);
            return false;
        }
        try {
            return (Boolean) Class.forName("com.shirudo.deserialguard.DeserialGuardInstaller")
                    .getMethod("install", int.class)
                    .invoke(null, release);
        } catch (java.lang.reflect.InvocationTargetException e) {
            // What install threw, not the reflection wrapper around it.
            Throwable cause = e.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            throw (Error) cause;
        }
    }
}

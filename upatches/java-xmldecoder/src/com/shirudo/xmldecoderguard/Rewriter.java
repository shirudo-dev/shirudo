// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.xmldecoderguard;

import java.lang.instrument.ClassFileTransformer;
import java.lang.invoke.MethodType;
import java.security.ProtectionDomain;
import java.util.HashMap;
import java.util.Map;

/**
 * Puts checks into one class of the decoder. A place for a check is the start
 * of a method, or the front of every call that the class makes of a method.
 * The check gets the first arguments of that method, where the object a call
 * is made on counts as its first.
 *
 * The JDK's code sees no class of the shield, only ShirudoHooks on the
 * bootstrap class path, so it calls a check through the check's slot:
 * ShirudoHooks.handle(slot).invokeExact(arguments). The code put in has no
 * branch and no local variable, so the stack map frames stay valid.
 *
 * A JVM of release 24 or newer rewrites with its own Class-File API, which
 * reads every class file of that JVM, and an older one with ASM.
 */
abstract class Rewriter implements ClassFileTransformer {
    static final String HOOKS = "com/shirudo/agent/hooks/v1/ShirudoHooks";
    static final String HANDLE_DESC = "(I)Ljava/lang/invoke/MethodHandle;";
    static final String MH = "java/lang/invoke/MethodHandle";

    /** A method of GuardCheck: its slot and its type. */
    static final class Check {
        final int slot;
        final MethodType type;

        Check(int slot, MethodType type) {
            this.slot = slot;
            this.type = type;
        }
    }

    private final Map<String, Check> checks = new HashMap<>();
    private final Map<String, Integer> expected = new HashMap<>();

    static Rewriter forThisJvm() throws ReflectiveOperationException {
        try {
            return (Rewriter) Class.forName("com.shirudo.xmldecoderguard.ClassFileRewriter")
                    .getDeclaredConstructor().newInstance();
        } catch (UnsupportedClassVersionError e) {
            // An older JVM refuses that class, which is compiled for release 24.
            return new AsmRewriter();
        }
    }

    /** Puts check at the start of a method of the class, given by name and descriptor. */
    Rewriter atStart(String method, Check check) {
        return put(method, 1, check);
    }

    /** Puts check in front of the class's calls of a method, given by owner.name and descriptor. It has to make count. */
    Rewriter beforeCalls(String method, int count, Check check) {
        return put(method, count, check);
    }

    private Rewriter put(String place, int count, Check check) {
        checks.put(place, check);
        expected.put(place, count);
        return this;
    }

    /** Rewrites the class: asks for a check at the start of each method and before each call, and puts it in. */
    abstract byte[] rewrite(byte[] bytes, Map<String, Integer> found);

    /** The check for the start of this method, or null. */
    final Check checkAtStart(String name, String desc, Map<String, Integer> found) {
        return find(name + desc, found);
    }

    /** The check for the front of a call of this method, or null. */
    final Check checkBeforeCall(String owner, String name, String desc, Map<String, Integer> found) {
        return find(owner + "." + name + desc, found);
    }

    private Check find(String place, Map<String, Integer> found) {
        Check check = checks.get(place);
        if (check != null) found.put(place, found.containsKey(place) ? found.get(place) + 1 : 1);
        return check;
    }

    /** Throws when the class does not have the places as expected, and the agent counts the shield as failed. */
    @Override
    public final byte[] transform(ClassLoader loader, String className, Class<?> redefining,
                                  ProtectionDomain domain, byte[] bytes) {
        // The JDK's class is the one of the bootstrap loader.
        if (loader != null) return null;
        Map<String, Integer> found = new HashMap<>();
        byte[] rewritten = rewrite(bytes, found);
        if (!found.equals(expected)) {
            throw new IllegalStateException("found " + found + ", expected " + expected);
        }
        return rewritten;
    }
}

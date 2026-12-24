// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.deserialguard;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;
import com.shirudo.agent.hooks.v1.ShirudoHooks;
import java.io.ObjectInputFilter;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.InvocationTargetException;
import java.util.function.BinaryOperator;

/**
 * A shield that refuses the classes known gadget chains are built from,
 * through the JDK's own filter API (JEP 290, JEP 415). It rewrites no
 * bytecode. On release 17 and newer it wraps the filter factory, so the
 * filter a stream or the application sets still applies beside the guard; on
 * release 9 to 16 it sets the JVM-wide filter when none is set yet.
 *
 * The JDK lets neither be replaced once set, so both stay in the JVM when
 * the shield is uninstalled. They ask a ShirudoHooks slot, which then holds
 * a fallback that refuses nothing, and which a later install binds again.
 */
public final class DeserialGuard implements Shield {
    /**
     * The refused classes, in the pattern syntax of
     * ObjectInputFilter.Config.createFilter. README.md names the chain each
     * entry breaks.
     */
    static final String DENY = String.join(";",
            "!org.apache.commons.collections.functors.*",
            "!org.apache.commons.collections4.functors.*",
            "!org.apache.commons.beanutils.BeanComparator",
            "!com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl",
            "!org.apache.xalan.xsltc.trax.TemplatesImpl",
            "!org.codehaus.groovy.runtime.ConvertedClosure",
            "!org.codehaus.groovy.runtime.MethodClosure",
            "!bsh.XThis*",
            "!com.sun.syndication.feed.impl.ObjectBean",
            "!com.rometools.rome.feed.impl.ObjectBean",
            "!com.mchange.v2.naming.ReferenceIndirector$ReferenceSerialized",
            "!org.springframework.core.SerializableTypeWrapper$MethodInvokeTypeProvider",
            "!org.springframework.transaction.jta.JtaTransactionManager",
            "!org.python.core.PyFunction");

    private static final MethodType REFUSES =
            MethodType.methodType(boolean.class, ObjectInputFilter.FilterInfo.class);

    private final ObjectInputFilter deny = ObjectInputFilter.Config.createFilter(DENY);

    private boolean installed;

    /**
     * The guard in front of next, the filter that would apply without it, or
     * of no filter when next is null: a class on the deny list is refused,
     * and every other check gets the answer of next.
     */
    private static final class Filter implements ObjectInputFilter {
        private final int slot;
        private final ObjectInputFilter next;

        Filter(int slot, ObjectInputFilter next) {
            this.slot = slot;
            this.next = next;
        }

        @Override
        public Status checkInput(FilterInfo info) {
            boolean refused;
            try {
                refused = (boolean) ShirudoHooks.handle(slot).invokeExact(info);
            } catch (RuntimeException | Error e) {
                throw e;
            } catch (Throwable t) {
                throw new IllegalStateException(t);
            }
            if (refused) return Status.REJECTED;
            return next == null ? Status.UNDECIDED : next.checkInput(info);
        }
    }

    /**
     * The factory the JVM had, which applies jdk.serialFilter and the filter
     * a stream sets, picks the filter as before, and the guard goes in front
     * of what it picks.
     */
    private static final class Factory implements BinaryOperator<ObjectInputFilter> {
        private final int slot;
        private final BinaryOperator<ObjectInputFilter> previous;

        Factory(int slot, BinaryOperator<ObjectInputFilter> previous) {
            this.slot = slot;
            this.previous = previous;
        }

        @Override
        public ObjectInputFilter apply(ObjectInputFilter current, ObjectInputFilter requested) {
            return new Filter(slot, previous.apply(current, requested));
        }
    }

    /** What the slot holds while the shield is installed. */
    private boolean refuses(ObjectInputFilter.FilterInfo info) {
        if (deny.checkInput(info) != ObjectInputFilter.Status.REJECTED) return false;
        // The name comes from the stream: print only the characters of a
        // Java binary name.
        String name = info.serialClass().getName().replaceAll("[^A-Za-z0-9_$.\\[;]", "?");
        System.err.println("Deserialization guard refused class " + name);
        return true;
    }

    @Override
    public void install(Context ctx) throws Exception {
        MethodHandle refuses = MethodHandles.lookup().bind(this, "refuses", REFUSES);
        int slot = ctx.hook("refuses", refuses, MethodHandles.empty(REFUSES));
        String where = "java.io.ObjectInputStream";
        try {
            if (Runtime.version().major() < 17) setFilter(slot);
            else setFactory(slot);
        } catch (IllegalStateException e) {
            // The factory is fixed once a stream exists, as in a running
            // service attached to, or by jdk.serialFilterFactory. The
            // JVM-wide filter can still be set, and reaches the streams
            // without a filter of their own, as on release 9 to 16.
            if (Runtime.version().major() < 17) throw e;
            setFilter(slot);
            where = "the JVM-wide filter only (" + e.getMessage() + ")";
        }
        installed = true;
        System.err.println("Deserialization guard installed on " + where);
    }

    @Override
    public void uninstall() {
        if (installed) System.err.println("Deserialization guard removed: it refuses no class now");
    }

    /** Whether an earlier install, by another class loader, set what the JVM has. */
    private static boolean ours(Object set, Class<?> type) {
        return set != null && set.getClass().getName().equals(type.getName());
    }

    private static void setFilter(int slot) {
        ObjectInputFilter set = ObjectInputFilter.Config.getSerialFilter();
        if (ours(set, Filter.class)) return;
        if (set != null) throw new IllegalStateException("a JVM-wide filter is already set");
        ObjectInputFilter.Config.setSerialFilter(new Filter(slot, null));
    }

    /** Reached by reflection, since this class is built for release 9. */
    @SuppressWarnings("unchecked")
    private static void setFactory(int slot) throws Exception {
        Class<?> config = ObjectInputFilter.Config.class;
        try {
            BinaryOperator<ObjectInputFilter> set = (BinaryOperator<ObjectInputFilter>)
                    config.getMethod("getSerialFilterFactory").invoke(null);
            if (ours(set, Factory.class)) return;
            config.getMethod("setSerialFilterFactory", BinaryOperator.class)
                    .invoke(null, new Factory(slot, set));
        } catch (InvocationTargetException e) {
            // What the JDK threw, IllegalStateException among them.
            Throwable cause = e.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            throw (Error) cause;
        }
    }
}

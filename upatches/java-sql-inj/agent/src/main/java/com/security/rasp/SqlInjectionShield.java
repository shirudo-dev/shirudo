// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.security.rasp;

import static net.bytebuddy.matcher.ElementMatchers.isInterface;
import static net.bytebuddy.matcher.ElementMatchers.isSubTypeOf;
import static net.bytebuddy.matcher.ElementMatchers.nameStartsWith;
import static net.bytebuddy.matcher.ElementMatchers.named;
import static net.bytebuddy.matcher.ElementMatchers.namedOneOf;
import static net.bytebuddy.matcher.ElementMatchers.not;
import static net.bytebuddy.matcher.ElementMatchers.takesArgument;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;
import java.lang.instrument.Instrumentation;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.sql.Connection;
import java.sql.Statement;
import java.util.List;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.agent.builder.ResettableClassFileTransformer;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.utility.JavaModule;

/*
 * Instruments every class that implements JDBC Statement or Connection,
 * the JVM's driver classes loaded already included: execute*() and
 * addBatch() of a String, and prepareStatement() and prepareCall(), start
 * with a call of the shield's ShirudoHooks slot, which
 * SqlInjectionAdvisor.check() is bound to while the shield is installed.
 * Byte Buddy registers its own transformer, for classes the shield cannot
 * name, and the uninstall resets it. It also catches what goes wrong with
 * a class and leaves the class as it was: Failures has the install fail
 * when that was a class loaded already.
 */
public final class SqlInjectionShield implements Shield {
    private static final MethodType CHECK = MethodType.methodType(void.class, String.class);

    private static final class Failures extends AgentBuilder.Listener.Adapter {
        private Throwable first;

        @Override
        public void onError(String type, ClassLoader loader, JavaModule module, boolean loaded, Throwable t) {
            System.err.println("[RASP Agent] " + type + " is not guarded: " + t);
            if (loaded)
                add(t);
        }

        synchronized void add(Throwable t) {
            if (first == null)
                first = t;
        }

        synchronized Throwable first() {
            return first;
        }
    }

    /* The JVM refuses a batch of classes as a whole. */
    private static final class Refusals extends AgentBuilder.RedefinitionStrategy.Listener.Adapter {
        private final Failures failures;

        Refusals(Failures failures) {
            this.failures = failures;
        }

        @Override
        public Iterable<? extends List<Class<?>>> onError(int index, List<Class<?>> batch, Throwable t,
                                                          List<Class<?>> types) {
            System.err.println("[RASP Agent] " + batch + " are not guarded: " + t);
            failures.add(t);
            return super.onError(index, batch, t, types);
        }
    }

    private Instrumentation inst;
    private ResettableClassFileTransformer transformer;

    @Override
    public void install(Context ctx) throws Exception {
        MethodHandle check = MethodHandles.lookup().findStatic(SqlInjectionAdvisor.class, "check", CHECK);
        int slot = ctx.hook("check", check, MethodHandles.empty(CHECK));
        Advice advice = Advice.withCustomMapping()
            .bind(StatementAdvice.Slot.class, slot)
            .to(StatementAdvice.class);

        Failures failures = new Failures();

        inst = ctx.instrumentation();
        transformer = new AgentBuilder.Default()
            .disableClassFormatChanges()
            .with(AgentBuilder.RedefinitionStrategy.RETRANSFORMATION)
            .with(new Refusals(failures))
            .with(failures)
            .type(isSubTypeOf(Statement.class).and(not(isInterface())))
            .transform((builder, type, loader, module, domain) -> builder.visit(
                advice.on(nameStartsWith("execute").or(named("addBatch"))
                    .and(takesArgument(0, String.class)))))
            .type(isSubTypeOf(Connection.class).and(not(isInterface())))
            .transform((builder, type, loader, module, domain) -> builder.visit(
                advice.on(namedOneOf("prepareStatement", "prepareCall")
                    .and(takesArgument(0, String.class)))))
            .installOn(inst);
        /* The agent calls uninstall(), which resets the transformer. */
        if (failures.first() != null)
            throw new IllegalStateException("a loaded JDBC class is not guarded", failures.first());
        System.out.println("[RASP Agent] SQL injection shield installed on JDBC Statement and Connection");
    }

    @Override
    public void uninstall() {
        if (transformer == null)
            return;
        transformer.reset(inst, AgentBuilder.RedefinitionStrategy.RETRANSFORMATION);
        transformer = null;
        System.out.println("[RASP Agent] SQL injection shield removed from JDBC Statement and Connection");
    }
}

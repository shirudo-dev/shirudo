// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.security.rasp;

import static net.bytebuddy.matcher.ElementMatchers.isInterface;
import static net.bytebuddy.matcher.ElementMatchers.isSubTypeOf;
import static net.bytebuddy.matcher.ElementMatchers.nameStartsWith;
import static net.bytebuddy.matcher.ElementMatchers.not;
import static net.bytebuddy.matcher.ElementMatchers.takesArgument;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;
import java.lang.instrument.Instrumentation;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.sql.Statement;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.agent.builder.ResettableClassFileTransformer;
import net.bytebuddy.asm.Advice;

/*
 * Instruments every class that implements JDBC Statement, the JVM's
 * driver classes loaded already included: execute(), executeQuery() and
 * executeUpdate() of a String start with a call of the shield's
 * ShirudoHooks slot, which SqlInjectionAdvisor.check() is bound to while
 * the shield is installed. Byte Buddy registers its own transformer, for
 * classes the shield cannot name, and the uninstall resets it.
 */
public final class SqlInjectionShield implements Shield {
    private static final MethodType CHECK = MethodType.methodType(void.class, String.class);

    private Instrumentation inst;
    private ResettableClassFileTransformer transformer;

    @Override
    public void install(Context ctx) throws Exception {
        MethodHandle check = MethodHandles.lookup().findStatic(SqlInjectionAdvisor.class, "check", CHECK);
        int slot = ctx.hook("check", check, MethodHandles.empty(CHECK));
        Advice advice = Advice.withCustomMapping()
            .bind(StatementAdvice.Slot.class, slot)
            .to(StatementAdvice.class);

        inst = ctx.instrumentation();
        transformer = new AgentBuilder.Default()
            .disableClassFormatChanges()
            .with(AgentBuilder.RedefinitionStrategy.RETRANSFORMATION)
            .type(isSubTypeOf(Statement.class).and(not(isInterface())))
            .transform((builder, type, loader, module, domain) -> builder.visit(
                advice.on(nameStartsWith("execute").and(takesArgument(0, String.class)))))
            .installOn(inst);
        System.out.println("[RASP Agent] SQL injection shield installed on JDBC Statement");
    }

    @Override
    public void uninstall() {
        if (transformer == null)
            return;
        transformer.reset(inst, AgentBuilder.RedefinitionStrategy.RETRANSFORMATION);
        transformer = null;
        System.out.println("[RASP Agent] SQL injection shield removed from JDBC Statement");
    }
}

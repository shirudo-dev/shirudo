// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.security.rasp;

import com.shirudo.agent.v1.Runner;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.matcher.ElementMatchers;
import java.lang.instrument.Instrumentation;
import java.sql.Connection;
import java.sql.Statement;

public class RaspAgent {

    /*
     * shirudo hands the agent the options "1:<property>=<payload>". Runner
     * checks their version, runs the install and sets that system property
     * once the shield is in, which tells shirudo that this JVM has it and
     * from which upatch. A JVM that starts with options of another version
     * starts without the shield.
     */
    public static void premain(String agentArgs, Instrumentation inst) throws Exception {
        Runner.premain("java-sql-inj", agentArgs, options -> install(inst));
    }

    private static void install(Instrumentation inst) {
        System.out.println("[RASP Agent] Initializing SQL Injection Shield...");

        new AgentBuilder.Default()
            // Every class that implements JDBC Statement, not the interfaces.
            .type(ElementMatchers.isSubTypeOf(Statement.class)
                    .and(ElementMatchers.not(ElementMatchers.isInterface())))
            .transform((builder, typeDescription, classLoader, module, protectionDomain) ->
                builder.method(
                    // execute(), executeQuery(), executeUpdate() and
                    // addBatch() of a String.
                    ElementMatchers.nameStartsWith("execute").or(ElementMatchers.named("addBatch"))
                        .and(ElementMatchers.takesArgument(0, String.class))
                )
                .intercept(Advice.to(SqlInjectionAdvisor.class))
            )
            // The same for the SQL a connection prepares: concatenation
            // into prepareStatement() is as common an injection site.
            .type(ElementMatchers.isSubTypeOf(Connection.class)
                    .and(ElementMatchers.not(ElementMatchers.isInterface())))
            .transform((builder, typeDescription, classLoader, module, protectionDomain) ->
                builder.method(
                    ElementMatchers.namedOneOf("prepareStatement", "prepareCall")
                        .and(ElementMatchers.takesArgument(0, String.class))
                )
                .intercept(Advice.to(SqlInjectionAdvisor.class))
            )
            .installOn(inst);
    }
}

// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.security.rasp;

import com.shirudo.agent.hooks.v1.ShirudoHooks;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import net.bytebuddy.asm.Advice;

/*
 * Byte Buddy copies enter() into the driver's methods, which see neither
 * this class nor the advisor: only ShirudoHooks, on the bootstrap class
 * path. The slot is bound in as a constant.
 */
public final class StatementAdvice {
    @Retention(RetentionPolicy.RUNTIME)
    @Target(ElementType.PARAMETER)
    @interface Slot {
    }

    private StatementAdvice() {
    }

    @Advice.OnMethodEnter
    static void enter(@Advice.Argument(0) String sql, @Slot int slot) throws Throwable {
        ShirudoHooks.handle(slot).invokeExact(sql);
    }
}

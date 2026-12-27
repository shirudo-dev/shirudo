// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.xmldecoderguard;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;
import com.shirudo.xmldecoderguard.Rewriter.Check;
import java.beans.Expression;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Method;

/**
 * Has java.beans.XMLDecoder call, construct and access only the JDK classes
 * that GuardCheck allows, and ends the decode on the first refusal.
 *
 * It changes six classes of the decoder, all known by name, so the agent's
 * own transformer hands them over: it keeps the change when another agent
 * retransforms one, counts the shield as failed when a transform throws, and
 * takes the change out when the target unloads the shield.
 */
public final class XmlDecoderGuard implements Shield {
    private static final String METHOD_UTIL_INVOKE = "sun/reflect/misc/MethodUtil.invoke"
            + "(Ljava/lang/reflect/Method;Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;";

    private boolean installed;

    @Override
    public void install(Context ctx) throws Exception {
        try {
            Class.forName("java.beans.XMLDecoder", false, null);
        } catch (ClassNotFoundException e) {
            System.err.println("XMLDecoder guard not needed: this JVM has no java.beans.XMLDecoder");
            return;
        }
        GuardCheck.setPlatformLoader(platformLoader());

        Check invoke = check(ctx, "invoke", Method.class, Object.class);
        ctx.retransform(
                rewrite(ctx, "MethodElementHandler", Rewriter.forThisJvm()
                        .beforeCalls(METHOD_UTIL_INVOKE, 1, invoke)),
                // A getter and a setter, each without an index and with one.
                rewrite(ctx, "PropertyElementHandler", Rewriter.forThisJvm()
                        .beforeCalls(METHOD_UTIL_INVOKE, 4, invoke)),
                rewrite(ctx, "ObjectElementHandler", Rewriter.forThisJvm()
                        .beforeCalls("java/beans/Expression.getValue()Ljava/lang/Object;", 1,
                                check(ctx, "evaluate", Expression.class))),
                rewrite(ctx, "NewElementHandler", Rewriter.forThisJvm()
                        .atStart("getValueObject(Ljava/lang/Class;[Ljava/lang/Object;)"
                                + "Lcom/sun/beans/decoder/ValueObject;", check(ctx, "construct", Class.class))),
                rewrite(ctx, "FieldElementHandler", Rewriter.forThisJvm()
                        .atStart("getFieldValue(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/Object;",
                                check(ctx, "read", Object.class, String.class))
                        .atStart("setFieldValue(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/Object;)V",
                                check(ctx, "write", Object.class, String.class))),
                // Where the decoder would hand a refusal to its listener and go on.
                rewrite(ctx, "DocumentHandler", Rewriter.forThisJvm()
                        .atStart("handleException(Ljava/lang/Exception;)V",
                                check(ctx, "rethrow", Exception.class))));
        installed = true;
        System.err.println("XMLDecoder guard installed on java.beans.XMLDecoder");
    }

    /** The agent undoes all that install() did, which went through its Context. */
    @Override
    public void uninstall() {
        if (installed) System.err.println("XMLDecoder guard removed from java.beans.XMLDecoder");
    }

    /**
     * The method of GuardCheck of this name, in a slot. The slot's fallback is
     * made of the JDK's handles alone: the slot keeps it for the life of the
     * JVM, and a method of the shield there would keep the shield's classes
     * loaded. MethodHandles.empty() is not in Java 8.
     */
    private static Check check(Context ctx, String name, Class<?>... parameters) throws ReflectiveOperationException {
        MethodType type = MethodType.methodType(void.class, parameters);
        MethodHandle none = MethodHandles.constant(Object.class, null).asType(MethodType.methodType(void.class));
        return new Check(ctx.hook(name, MethodHandles.lookup().findStatic(GuardCheck.class, name, type),
                MethodHandles.dropArguments(none, 0, parameters)), type);
    }

    /** Hands the class of the decoder to the rewriter whenever it is retransformed, and returns it. */
    private static Class<?> rewrite(Context ctx, String name, Rewriter rewriter) throws ClassNotFoundException {
        Class<?> type = Class.forName("com.sun.beans.decoder." + name, false, null);
        ctx.transform("com/sun/beans/decoder/" + name, rewriter);
        return type;
    }

    /**
     * The platform loader on release 9 and later, the extension loader on 8:
     * the parent of the JDK's own system class loader. A JVM can run with
     * another system class loader. Then release 9 and later have a method for
     * it, called by reflection because this class is built for release 8,
     * where the extension loader is the top of the chain. That call takes a
     * JVM of release 11 to 21 over 10 ms, so the others do without it.
     */
    private static ClassLoader platformLoader() throws ReflectiveOperationException {
        ClassLoader loader = ClassLoader.getSystemClassLoader();
        if (loader.getClass().getClassLoader() == null) {
            loader = loader.getParent();
        } else {
            try {
                loader = (ClassLoader) ClassLoader.class.getMethod("getPlatformClassLoader").invoke(null);
            } catch (NoSuchMethodException e) {
                while (loader.getParent() != null) loader = loader.getParent();
            }
        }
        if (loader == null) throw new IllegalStateException("the platform class loader is not known");
        return loader;
    }
}

// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.xmldecoderguard;

import java.beans.Expression;
import java.beans.XMLDecoder;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.concurrent.BlockingQueue;

/**
 * The checks that the JDK's bean decoder calls, through the shield's
 * ShirudoHooks slots, before it calls, constructs or accesses what a document
 * names. A class that the JDK defines may be constructed or called only when
 * it is on a short list. Classes of the application are not restricted.
 */
public final class GuardCheck {
    // How a refusal's message starts, by which rethrow() knows one.
    private static final String REFUSED = "XMLDecoder guard refused ";
    // The platform loader on release 9 and later, the extension loader on 8,
    // which the shield finds and hands over before it installs a hook.
    private static volatile ClassLoader platform;

    // The JDK's tool modules are defined by the application loader on
    // release 9 and later, and tools.jar, when it is on the class path, holds them on release 8.
    private static final String[] JDK_PACKAGES = {
        "jdk.", "sun.", "com.sun.tools.", "com.sun.jdi.", "com.sun.source.",
    };

    // A JDK class that may be constructed and called.
    private static final Class<?>[] FAMILIES = {
        Number.class, Enum.class, Date.class, Calendar.class, TimeZone.class,
    };
    // A collection or a map of these packages, unless it is a blocking queue,
    // which waits. Elsewhere one does more than hold values, as
    // java.beans.beancontext creates an object by its name.
    private static final Class<?>[] CONTAINERS = {Collection.class, Map.class};
    private static final Set<String> CONTAINER_PACKAGES = new HashSet<>(Arrays.asList(
            "java.util", "java.util.concurrent"));
    private static final Set<String> EXACT = new HashSet<>(Arrays.asList(
            "java.lang.Object", "java.lang.String", "java.lang.Boolean", "java.lang.Character",
            "java.lang.StringBuilder", "java.lang.StringBuffer",
            "java.util.Locale", "java.util.UUID", "java.util.Currency", "java.util.BitSet",
            "java.util.Optional", "java.util.Collections", "java.util.Arrays", "java.util.Objects",
            "java.awt.Color", "java.awt.Point", "java.awt.Dimension", "java.awt.Rectangle",
            "java.awt.Insets"));
    private static final String[] PACKAGES = {"java.math.", "java.time.", "java.awt.geom."};
    // A JDK class that may be constructed, and none of its methods called: a
    // document names these as values.
    private static final Set<String> CONSTRUCT_ONLY = new HashSet<>(Arrays.asList(
            "java.io.File", "java.net.URI"));

    private GuardCheck() {}

    /** Names the loader of the JDK's platform classes, which the checks tell from the application's. */
    public static void setPlatformLoader(ClassLoader loader) {
        platform = loader;
    }

    /** Refuses a call of method on target, or on the class target for a static method. */
    public static void invoke(Method method, Object target) {
        Class<?> declaring = method.getDeclaringClass();
        String name = method.getName();
        Class<?> type = target instanceof Class ? (Class<?>) target : target.getClass();
        if (declaring == Class.class) {
            // newInstance is how the decoder runs a constructor without
            // arguments. XMLEncoder writes a public field, of a Point for
            // one, as Class.getField(name) and Field.set(object, value).
            if (name.equals("newInstance")) {
                construct(type);
                return;
            }
            if (!name.equals("getField")) throw refuse(declaring, name);
        } else if (declaring == Field.class) {
            if (!name.equals("set")) throw refuse(declaring, name);
            if (target instanceof Field) {
                Field field = (Field) target;
                if (Modifier.isStatic(field.getModifiers()) || refusedToCall(field.getDeclaringClass())) {
                    throw refuse(field.getDeclaringClass(), field.getName());
                }
            }
            return;
        } else if (declaring == XMLDecoder.class && name.equals("getOwner")) {
            // XMLEncoder writes this first into an archive with an owner. The
            // application gave the owner, whose methods are checked as others.
            return;
        } else if (refusedToCall(declaring)) {
            throw refuse(declaring, name);
        }
        if (refusedToCall(type)) throw refuse(type, name);
    }

    /**
     * Refuses the evaluation of expression, which has a target, a name and
     * arguments. java.beans.Statement picks the method only when it runs, so
     * every method that it could pick has to pass. It does three things
     * without a method, and they pass, as they do for the elements class and
     * array: it finds a class by its name, makes an array, and reads or
     * writes an element of one.
     */
    public static void evaluate(Expression expression) {
        Object target = expression.getTarget();
        String name = expression.getMethodName();
        Object[] arguments = expression.getArguments();
        if (target instanceof Class) {
            evaluate((Class<?>) target, name.equals("new") ? "newInstance" : name, arguments);
        } else if (target != null && !(target.getClass().isArray() && (name.equals("get") || name.equals("set")))) {
            for (Method method : candidates(target.getClass(), name, arguments)) invoke(method, target);
        }
    }

    // A class answers to the methods it has, and to those of Class when none of them fits.
    private static void evaluate(Class<?> type, String name, Object[] arguments) {
        if (type == Class.class && name.equals("forName") && arguments.length == 1) return;
        if (name.equals("newInstance")) {
            if (type.isArray()) return;
            construct(type);
        }
        List<Method> own;
        try {
            own = candidates(type, name, arguments);
        } catch (LinkageError e) {
            // A method of the class names one that is missing, and then no
            // method of it can be found, here or by Statement. A constructor
            // can, for which Statement looks first, and the class has passed.
            if (name.equals("newInstance")) return;
            throw e;
        }
        for (Method method : own) invoke(method, type);
        if (own.size() == 1 && surelyPicked(own.get(0))) return;
        for (Method method : candidates(Class.class, name, arguments)) invoke(method, type);
    }

    /**
     * The public methods of type by this name that the arguments fit. A
     * method of a class that is not public is called through a public
     * superclass or interface that has it, so the method there counts.
     */
    private static List<Method> candidates(Class<?> type, String name, Object[] arguments) {
        List<Method> candidates = new ArrayList<>();
        for (Method method : type.getMethods()) {
            if (!method.getName().equals(name) || !fits(method, arguments)) continue;
            Class<?> declaring = method.getDeclaringClass();
            if (Modifier.isPublic(declaring.getModifiers())) {
                candidates.add(method);
                continue;
            }
            for (Class<?> above : declaring.getInterfaces()) candidates.addAll(candidates(above, name, arguments));
            if (declaring.getSuperclass() != null) {
                candidates.addAll(candidates(declaring.getSuperclass(), name, arguments));
            }
        }
        return candidates;
    }

    // Variable arguments always fit here, where Statement looks at their types.
    private static boolean fits(Method method, Object[] arguments) {
        MethodType type = MethodType.methodType(void.class, method.getParameterTypes()).wrap();
        int fixed = type.parameterCount() - (method.isVarArgs() ? 1 : 0);
        if (arguments.length < fixed || arguments.length > fixed && !method.isVarArgs()) return false;
        for (int i = 0; i < fixed; i++) {
            if (arguments[i] != null && !type.parameterType(i).isInstance(arguments[i])) return false;
        }
        return true;
    }

    // Statement passes over a method in a package that its module does not
    // export, and over one whose variable arguments do not fit.
    private static boolean surelyPicked(Method method) {
        try {
            return !MethodHandles.publicLookup().unreflect(method).isVarargsCollector();
        } catch (IllegalAccessException e) {
            return false;
        }
    }

    /** Refuses the construction of type, which is null for an element without a class. */
    public static void construct(Class<?> type) {
        if (type == null) return; // The decoder fails on its own account.
        Class<?> element = element(type);
        if (definedByJdk(element) && !listed(element) && !CONSTRUCT_ONLY.contains(element.getName())) {
            throw refuse(type, "<init>");
        }
    }

    /** Refuses a read of the public field name of bean, or of the class bean for a static field. */
    public static void read(Object bean, String name) {
        field(bean, name, false);
    }

    /** Refuses a write of the public field name of bean, and of any static field. */
    public static void write(Object bean, String name) {
        field(bean, name, true);
    }

    // The field is the one the decoder resolves: it may be inherited, or static.
    private static void field(Object bean, String name, boolean write) {
        if (bean == null || name == null) return; // The decoder fails on its own account.
        Class<?> type = bean instanceof Class ? (Class<?>) bean : bean.getClass();
        Field field;
        try {
            field = type.getField(name);
        } catch (NoSuchFieldException e) {
            return; // The same.
        } catch (SecurityException e) {
            throw refuse(type, name);
        }
        Class<?> declaring = field.getDeclaringClass();
        if (refusedToCall(type) || refusedToCall(declaring) || (write && Modifier.isStatic(field.getModifiers()))) {
            throw refuse(declaring, field.getName());
        }
    }

    /**
     * Throws the refusal that exception or one of its causes is, so that the
     * decode ends. A refusal is a plain SecurityException, which an
     * application can send to another JVM. Another one with such a message
     * would end the decode too, and let no call pass.
     */
    public static void rethrow(Exception exception) {
        Throwable t = exception;
        for (int hops = 0; t != null && hops < 16; hops++, t = t.getCause()) {
            if (t instanceof SecurityException && t.getMessage() != null && t.getMessage().startsWith(REFUSED)) {
                throw (SecurityException) t;
            }
        }
    }

    private static boolean refusedToCall(Class<?> type) {
        Class<?> element = element(type);
        return definedByJdk(element) && !listed(element);
    }

    // For an array, the type of its elements decides.
    private static Class<?> element(Class<?> type) {
        while (type.isArray()) type = type.getComponentType();
        return type;
    }

    private static boolean definedByJdk(Class<?> type) {
        if (type.isPrimitive()) return false;
        try {
            ClassLoader loader = type.getClassLoader();
            if (loader == null || loader == platform) return true;
        } catch (SecurityException e) {
            // A class whose origin cannot be told is refused.
            return true;
        }
        String name = type.getName();
        for (String prefix : JDK_PACKAGES) {
            if (name.startsWith(prefix)) return true;
        }
        return false;
    }

    private static boolean listed(Class<?> type) {
        String name = type.getName();
        if (!name.startsWith("java.")) return false;
        if (EXACT.contains(name)) return true;
        for (String prefix : PACKAGES) {
            if (name.startsWith(prefix)) return true;
        }
        for (Class<?> family : FAMILIES) {
            if (family.isAssignableFrom(type)) return true;
        }
        if (!CONTAINER_PACKAGES.contains(name.substring(0, name.lastIndexOf('.')))) return false;
        if (BlockingQueue.class.isAssignableFrom(type)) return false;
        for (Class<?> container : CONTAINERS) {
            if (container.isAssignableFrom(type)) return true;
        }
        return false;
    }

    private static SecurityException refuse(Class<?> type, String member) {
        String message = REFUSED + type.getName() + "." + member;
        System.err.println(message);
        return new SecurityException(message);
    }
}

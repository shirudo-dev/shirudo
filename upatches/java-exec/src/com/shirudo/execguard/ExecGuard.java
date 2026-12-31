// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.execguard;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;
import java.lang.instrument.ClassFileTransformer;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.security.ProtectionDomain;
import java.util.concurrent.atomic.AtomicBoolean;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/**
 * A shield that has java.lang.ProcessBuilder refuse a shell command string
 * that chains or substitutes commands, the shape of an OS command injection,
 * before the process starts. It prepends a call of ExecCheck.check to the
 * private start(Redirect[]) of release 9 and newer, which start(),
 * startPipeline and every Runtime.exec reach, or to start() on release 8,
 * which has no other.
 *
 * ProcessBuilder is java.base code, which sees only the bootstrap loader: it
 * calls the check through a ShirudoHooks slot, which holds a no-op once the
 * shield is uninstalled. The uninstall then has the agent restore the class.
 */
public final class ExecGuard implements Shield {
    private static final String TARGET = "java/lang/ProcessBuilder";
    private static final String HOOKS = "com/shirudo/agent/hooks/v1/ShirudoHooks";
    private static final String MH = "java/lang/invoke/MethodHandle";
    private static final MethodType CHECK = MethodType.methodType(void.class, ProcessBuilder.class);

    private boolean installed;

    @Override
    public void install(Context ctx) throws Exception {
        MethodHandle check = MethodHandles.lookup().findStatic(ExecCheck.class, "check", CHECK);
        // A no-op of the check's type: release 8 has no MethodHandles.empty().
        MethodHandle nothing = MethodHandles.identity(ProcessBuilder.class).asType(CHECK);
        int slot = ctx.hook("check", check, nothing);
        String start = startDescriptor();
        AtomicBoolean transformed = new AtomicBoolean();
        ctx.transform(TARGET, new ClassFileTransformer() {
            @Override
            public byte[] transform(ClassLoader loader, String name, Class<?> redefining,
                                    ProtectionDomain domain, byte[] bytes) {
                byte[] guarded = prependCheck(bytes, start, slot);
                transformed.set(true);
                return guarded;
            }
        });
        ctx.retransform(ProcessBuilder.class);
        if (!transformed.get()) throw new IllegalStateException("ProcessBuilder was not transformed");
        installed = true;
        System.err.println("java-exec guard installed on java.lang.ProcessBuilder.start");
    }

    @Override
    public void uninstall() {
        if (installed) System.err.println("java-exec guard removed from java.lang.ProcessBuilder.start");
    }

    /** The descriptor of start(Redirect[]) where the JDK has it, release 9 and newer, else of start(). */
    private static String startDescriptor() {
        try {
            ProcessBuilder.class.getDeclaredMethod("start", ProcessBuilder.Redirect[].class);
            return "([Ljava/lang/ProcessBuilder$Redirect;)Ljava/lang/Process;";
        } catch (NoSuchMethodException e) {
            return "()Ljava/lang/Process;";
        }
    }

    /** The added code has no branch, so the stack map frames ASM copies stay valid. */
    private static byte[] prependCheck(byte[] bytes, String start, int slot) {
        ClassReader reader = new ClassReader(bytes);
        ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
        boolean[] found = new boolean[1];
        reader.accept(new ClassVisitor(Opcodes.ASM9, writer) {
            @Override
            public MethodVisitor visitMethod(int access, String method, String descriptor,
                                             String signature, String[] exceptions) {
                MethodVisitor next = super.visitMethod(access, method, descriptor, signature, exceptions);
                if (!method.equals("start") || !descriptor.equals(start)) return next;
                found[0] = true;
                return new MethodVisitor(Opcodes.ASM9, next) {
                    @Override
                    public void visitCode() {
                        super.visitCode();
                        visitLdcInsn(slot);
                        visitMethodInsn(Opcodes.INVOKESTATIC, HOOKS, "handle", "(I)L" + MH + ";", false);
                        visitVarInsn(Opcodes.ALOAD, 0);
                        visitMethodInsn(Opcodes.INVOKEVIRTUAL, MH, "invokeExact",
                                CHECK.toMethodDescriptorString(), false);
                    }
                };
            }
        }, 0);
        if (!found[0]) throw new IllegalStateException("ProcessBuilder has no start" + start);
        return writer.toByteArray();
    }
}

// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.execguard;

import com.shirudo.agent.v1.Runner;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;
import net.bytebuddy.agent.ByteBuddyAgent;
import net.bytebuddy.jar.asm.ClassReader;
import net.bytebuddy.jar.asm.ClassVisitor;
import net.bytebuddy.jar.asm.ClassWriter;
import net.bytebuddy.jar.asm.Label;
import net.bytebuddy.jar.asm.MethodVisitor;
import net.bytebuddy.jar.asm.Opcodes;
import net.bytebuddy.jar.asm.Type;
import net.bytebuddy.utility.OpenedClassReader;

/**
 * Has java.lang.ProcessBuilder refuse a shell command string that chains or
 * substitutes commands, the shape of an OS command injection, before the
 * process starts. ExecAdvice is the check. Its bytecode is copied to the start
 * of the private start(Redirect[]) of release 9 and newer, which start(),
 * startPipeline and every Runtime.exec reach, or of start() on release 8,
 * which has no other. Applies at JVM start through -javaagent (premain) and
 * by dynamic attach (agentmain).
 *
 * The copy is made with the ASM inside Byte Buddy, by a plain
 * ClassFileTransformer: Byte Buddy's AgentBuilder and Advice would load about
 * a thousand classes into every JVM the upatch reaches, a third of a second
 * or more of start-up.
 */
public final class ExecGuardAgent {
    private static final String OWNER = "java/lang/ProcessBuilder";
    private static final String ADVICE = "enter";
    private static final String ADVICE_DESCRIPTOR = "(Ljava/lang/ProcessBuilder;)V";

    private static boolean installed;

    private ExecGuardAgent() {}

    /** Dynamic-attach launcher: java -jar java-exec.jar <pid>. */
    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Usage: java -jar java-exec.jar <pid>");
        ByteBuddyAgent.attach(new File(ExecGuardAgent.class.getProtectionDomain()
                .getCodeSource().getLocation().toURI()), args[0]);
    }

    /**
     * -javaagent entry: applies the guard as the JVM starts, and never stops
     * the JVM. shirudo hands the agent the options "1:<property>=<value>":
     * Runner checks their version, runs the install and sets that property
     * once the guard is in, which tells shirudo that this JVM has it.
     */
    public static void premain(String args, Instrumentation instrumentation) {
        Runner.premain("java-exec", args, options -> install(instrumentation));
    }

    /** Dynamic-attach entry: applies the guard to a running JVM, or fails the attach. */
    public static void agentmain(String args, Instrumentation instrumentation) throws Exception {
        try {
            Runner.agentmain(args, options -> install(instrumentation));
        } catch (Exception e) {
            System.err.println("java-exec: not installed: " + e);
            throw e;
        }
    }

    private static synchronized void install(Instrumentation instrumentation) throws Exception {
        if (installed) return;
        if (!instrumentation.isRetransformClassesSupported()
                || !instrumentation.isModifiableClass(ProcessBuilder.class))
            throw new IllegalStateException("ProcessBuilder cannot be retransformed");
        Guard guard = new Guard(adviceClass(), startDescriptor());
        // Stays registered, so that a retransformation by another agent,
        // which starts again from the JDK's bytes, keeps the check.
        instrumentation.addTransformer(guard, true);
        instrumentation.retransformClasses(ProcessBuilder.class);
        if (guard.failed != null) throw new IllegalStateException("ProcessBuilder was not transformed", guard.failed);
        if (!guard.copied) throw new IllegalStateException("ProcessBuilder was not transformed");
        installed = true;
        System.err.println("java-exec guard installed on java.lang.ProcessBuilder.start");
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

    /** The class file of ExecAdvice, from the agent jar. */
    private static byte[] adviceClass() throws IOException {
        try (InputStream in = ExecGuardAgent.class.getResourceAsStream("ExecAdvice.class")) {
            if (in == null) throw new IOException("ExecAdvice.class missing from the agent jar");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            for (int n; (n = in.read(buffer)) > 0; ) out.write(buffer, 0, n);
            return out.toByteArray();
        }
    }

    /** Copies ExecAdvice.enter to the start of the start method of ProcessBuilder. */
    private static final class Guard implements ClassFileTransformer {
        private final byte[] advice;
        private final String start;
        volatile boolean copied;
        volatile Throwable failed;

        Guard(byte[] advice, String start) {
            this.advice = advice;
            this.start = start;
        }

        @Override
        public byte[] transform(ClassLoader loader, String name, Class<?> redefined,
                                ProtectionDomain domain, byte[] bytes) {
            if (loader != null || !OWNER.equals(name)) return null;
            try {
                ClassReader reader = OpenedClassReader.of(bytes);
                // COMPUTE_MAXS, not COMPUTE_FRAMES: the frames are copied, so
                // ASM loads no class to merge types.
                ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
                boolean[] found = new boolean[1];
                reader.accept(new ClassVisitor(OpenedClassReader.ASM_API, writer) {
                    @Override
                    public MethodVisitor visitMethod(int access, String method, String descriptor,
                                                     String signature, String[] exceptions) {
                        MethodVisitor next = super.visitMethod(access, method, descriptor, signature, exceptions);
                        if (!method.equals("start") || !descriptor.equals(start)) return next;
                        found[0] = true;
                        return new MethodVisitor(OpenedClassReader.ASM_API, next) {
                            @Override
                            public void visitCode() {
                                super.visitCode();
                                copyAdvice(mv, descriptor);
                            }
                        };
                    }
                }, ClassReader.EXPAND_FRAMES);
                if (!found[0]) throw new IllegalStateException("ProcessBuilder has no start" + start);
                byte[] guarded = writer.toByteArray();
                copied = true;
                return guarded;
            } catch (Throwable t) {
                // The JVM ignores what a transformer throws: keep it for install.
                failed = t;
                return null;
            }
        }

        /**
         * Writes the code of ExecAdvice.enter to target, the start of a start
         * method with the given descriptor. enter's parameter, the
         * ProcessBuilder, is slot 0 in both; enter's other locals move past
         * start's parameters, its frames get those parameters, and its returns
         * jump to the start's own first instruction.
         */
        private void copyAdvice(MethodVisitor target, String descriptor) {
            Type[] parameters = Type.getArgumentTypes(descriptor);
            int base = 1;
            for (Type t : parameters) base += t.getSize();
            Object[] head = new Object[1 + parameters.length];
            head[0] = OWNER;
            for (int i = 0; i < parameters.length; i++) head[1 + i] = frameType(parameters[i]);
            int shift = base - 1;
            Label end = new Label();
            boolean[] found = new boolean[1];
            new ClassReader(advice).accept(new ClassVisitor(OpenedClassReader.ASM_API) {
                @Override
                public MethodVisitor visitMethod(int access, String method, String desc,
                                                 String signature, String[] exceptions) {
                    if (!method.equals(ADVICE) || !desc.equals(ADVICE_DESCRIPTOR)) return null;
                    found[0] = true;
                    // Only the instructions, frames and handlers go to target:
                    // not visitCode, visitMaxs, visitEnd, line numbers,
                    // local variable names or annotations.
                    return new MethodVisitor(OpenedClassReader.ASM_API) {
                        private int slot(int var) {
                            return var == 0 ? 0 : var + shift;
                        }

                        @Override
                        public void visitInsn(int opcode) {
                            if (opcode == Opcodes.RETURN) target.visitJumpInsn(Opcodes.GOTO, end);
                            else target.visitInsn(opcode);
                        }

                        @Override
                        public void visitVarInsn(int opcode, int var) {
                            target.visitVarInsn(opcode, slot(var));
                        }

                        @Override
                        public void visitIincInsn(int var, int increment) {
                            target.visitIincInsn(slot(var), increment);
                        }

                        @Override
                        public void visitFrame(int type, int locals, Object[] local, int stack, Object[] onStack) {
                            Object[] merged = new Object[head.length + locals - 1];
                            System.arraycopy(head, 0, merged, 0, head.length);
                            System.arraycopy(local, 1, merged, head.length, locals - 1);
                            target.visitFrame(Opcodes.F_NEW, merged.length, merged, stack, onStack);
                        }

                        @Override
                        public void visitIntInsn(int opcode, int operand) {
                            target.visitIntInsn(opcode, operand);
                        }

                        @Override
                        public void visitTypeInsn(int opcode, String type) {
                            target.visitTypeInsn(opcode, type);
                        }

                        @Override
                        public void visitFieldInsn(int opcode, String owner, String name, String desc) {
                            target.visitFieldInsn(opcode, owner, name, desc);
                        }

                        @Override
                        public void visitMethodInsn(int opcode, String owner, String name, String desc,
                                                    boolean isInterface) {
                            target.visitMethodInsn(opcode, owner, name, desc, isInterface);
                        }

                        @Override
                        public void visitJumpInsn(int opcode, Label label) {
                            target.visitJumpInsn(opcode, label);
                        }

                        @Override
                        public void visitLabel(Label label) {
                            target.visitLabel(label);
                        }

                        @Override
                        public void visitLdcInsn(Object value) {
                            target.visitLdcInsn(value);
                        }

                        @Override
                        public void visitTableSwitchInsn(int min, int max, Label dflt, Label... labels) {
                            target.visitTableSwitchInsn(min, max, dflt, labels);
                        }

                        @Override
                        public void visitLookupSwitchInsn(Label dflt, int[] keys, Label[] labels) {
                            target.visitLookupSwitchInsn(dflt, keys, labels);
                        }

                        @Override
                        public void visitMultiANewArrayInsn(String desc, int dimensions) {
                            target.visitMultiANewArrayInsn(desc, dimensions);
                        }

                        @Override
                        public void visitTryCatchBlock(Label from, Label to, Label handler, String type) {
                            target.visitTryCatchBlock(from, to, handler, type);
                        }

                        @Override
                        public void visitInvokeDynamicInsn(String name, String desc,
                                                           net.bytebuddy.jar.asm.Handle bootstrap,
                                                           Object... arguments) {
                            // A call site would belong to ExecAdvice: the
                            // advice is built for release 8 without lambdas.
                            throw new IllegalStateException("ExecAdvice uses invokedynamic");
                        }
                    };
                }
            }, ClassReader.EXPAND_FRAMES);
            if (!found[0]) throw new IllegalStateException("ExecAdvice has no " + ADVICE + ADVICE_DESCRIPTOR);
            target.visitLabel(end);
            target.visitFrame(Opcodes.F_NEW, head.length, head, 0, new Object[0]);
        }

        /** The frame entry of a parameter: references are named by their internal name. */
        private static Object frameType(Type type) {
            switch (type.getSort()) {
                case Type.BOOLEAN: case Type.BYTE: case Type.CHAR: case Type.SHORT: case Type.INT:
                    return Opcodes.INTEGER;
                case Type.LONG: return Opcodes.LONG;
                case Type.FLOAT: return Opcodes.FLOAT;
                case Type.DOUBLE: return Opcodes.DOUBLE;
                default: return type.getInternalName();
            }
        }
    }
}

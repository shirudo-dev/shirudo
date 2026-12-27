// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.xmldecoderguard;

import java.util.Map;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** The rewrite with ASM, for a JVM of release 8 to 23. */
final class AsmRewriter extends Rewriter {
    @Override
    byte[] rewrite(byte[] bytes, final Map<String, Integer> found) {
        ClassReader reader = new ClassReader(bytes);
        ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
        reader.accept(new ClassVisitor(Opcodes.ASM9, writer) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String desc, String sig, String[] exc) {
                int first = (access & Opcodes.ACC_STATIC) == 0 ? 1 : 0;
                return new Checks(super.visitMethod(access, name, desc, sig, exc),
                        checkAtStart(name, desc, found), first, found);
            }
        }, 0);
        return writer.toByteArray();
    }

    private final class Checks extends MethodVisitor {
        private final Check start;
        private final int first;
        private final Map<String, Integer> found;

        /** first is the local variable of the method's first argument. */
        Checks(MethodVisitor visitor, Check start, int first, Map<String, Integer> found) {
            super(Opcodes.ASM9, visitor);
            this.start = start;
            this.first = first;
            this.found = found;
        }

        @Override
        public void visitCode() {
            super.visitCode();
            if (start == null) return;
            handle(start);
            for (int i = 0; i < start.type.parameterCount(); i++) visitVarInsn(Opcodes.ALOAD, first + i);
            invokeExact(start);
        }

        @Override
        public void visitMethodInsn(int opcode, String owner, String name, String desc, boolean isInterface) {
            Check check = checkBeforeCall(owner, name, desc, found);
            if (check != null) {
                // The arguments of the call are on the stack and stay there:
                // one, a, or three, a b c, of which the check gets a and b.
                boolean one = check.type.parameterCount() == 1;
                if (one) {
                    visitInsn(Opcodes.DUP); // a a
                } else {
                    visitInsn(Opcodes.DUP_X2);
                    visitInsn(Opcodes.POP); // c a b
                    visitInsn(Opcodes.DUP2_X1); // a b c a b
                }
                handle(check);
                // The handle goes under the copies.
                if (one) {
                    visitInsn(Opcodes.SWAP);
                } else {
                    visitInsn(Opcodes.DUP_X2);
                    visitInsn(Opcodes.POP);
                }
                invokeExact(check);
            }
            super.visitMethodInsn(opcode, owner, name, desc, isInterface);
        }

        private void handle(Check check) {
            visitLdcInsn(check.slot);
            super.visitMethodInsn(Opcodes.INVOKESTATIC, HOOKS, "handle", HANDLE_DESC, false);
        }

        private void invokeExact(Check check) {
            super.visitMethodInsn(Opcodes.INVOKEVIRTUAL, MH, "invokeExact",
                    check.type.toMethodDescriptorString(), false);
        }
    }
}

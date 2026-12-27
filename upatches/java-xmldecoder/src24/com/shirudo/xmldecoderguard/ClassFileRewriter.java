// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.xmldecoderguard;

import java.lang.classfile.ClassFile;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.classfile.MethodModel;
import java.lang.classfile.MethodTransform;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.util.Map;

/**
 * The rewrite with the Class-File API of the JVM it runs in, of release 24 or
 * newer. build.sh compiles it for release 24, apart from the rest.
 */
final class ClassFileRewriter extends Rewriter {
    private static final ClassDesc HOOKS_CLASS = ClassDesc.ofInternalName(HOOKS);
    private static final ClassDesc MH_CLASS = ClassDesc.ofInternalName(MH);

    @Override
    byte[] rewrite(byte[] bytes, Map<String, Integer> found) {
        ClassFile file = ClassFile.of();
        return file.transformClass(file.parse(bytes), (builder, element) -> {
            if (element instanceof MethodModel method) {
                Check start = checkAtStart(method.methodName().stringValue(),
                        method.methodType().stringValue(), found);
                builder.transformMethod(method, MethodTransform.transformingCode(new Checks(start, found)));
            } else {
                builder.with(element);
            }
        });
    }

    private final class Checks implements CodeTransform {
        private final Check start;
        private final Map<String, Integer> found;

        Checks(Check start, Map<String, Integer> found) {
            this.start = start;
            this.found = found;
        }

        @Override
        public void atStart(CodeBuilder b) {
            if (start == null) return;
            handle(b, start);
            for (int i = 0; i < start.type.parameterCount(); i++) b.aload(b.parameterSlot(i));
            invokeExact(b, start);
        }

        @Override
        public void accept(CodeBuilder b, CodeElement element) {
            if (element instanceof InvokeInstruction call) {
                Check check = checkBeforeCall(call.owner().asInternalName(),
                        call.name().stringValue(), call.type().stringValue(), found);
                if (check != null) {
                    // As in AsmRewriter: copies of a, or of a and b of a b c, and the handle under them.
                    boolean one = check.type.parameterCount() == 1;
                    if (one) b.dup();
                    else b.dup_x2().pop().dup2_x1();
                    handle(b, check);
                    if (one) b.swap();
                    else b.dup_x2().pop();
                    invokeExact(b, check);
                }
            }
            b.with(element);
        }

        private static void handle(CodeBuilder b, Check check) {
            b.loadConstant(check.slot)
                    .invokestatic(HOOKS_CLASS, "handle", MethodTypeDesc.ofDescriptor(HANDLE_DESC));
        }

        private static void invokeExact(CodeBuilder b, Check check) {
            b.invokevirtual(MH_CLASS, "invokeExact",
                    MethodTypeDesc.ofDescriptor(check.type.toMethodDescriptorString()));
        }
    }
}

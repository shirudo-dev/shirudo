// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.test.shield;

import com.shirudo.agent.api.v1.Context;
import com.shirudo.agent.api.v1.Shield;
import java.io.File;
import java.lang.classfile.ClassFile;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.TypeKind;
import java.lang.classfile.instruction.ReturnInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.lang.instrument.ClassFileTransformer;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.security.ProtectionDomain;

/*
 * A test shield: Greeter.greet() returns "shielded:" before what it
 * returned, through a ShirudoHooks slot. Installed under a name that
 * starts with "fails", it fails to install, and under one that starts with
 * "loads", all it does is load Greeter. While the file the property
 * test.break names exists, its transformer throws.
 */
public final class Upper implements Shield {
	private static final ClassDesc HOOKS = ClassDesc.of("com.shirudo.agent.hooks.v1.ShirudoHooks");
	private static final ClassDesc MH = ClassDesc.of("java.lang.invoke.MethodHandle");
	private static final ClassDesc STRING = ClassDesc.of("java.lang.String");

	public static String rewrite(String s) {
		return "shielded:" + s;
	}

	private String name;

	@Override
	public void install(Context ctx) throws Exception {
		name = ctx.name();
		if (name.startsWith("fails"))
			throw new IllegalStateException("asked to fail");
		if (name.startsWith("loads")) {
			Class.forName("com.test.Greeter", true, ClassLoader.getSystemClassLoader());
			return;
		}

		MethodType type = MethodType.methodType(String.class, String.class);
		MethodHandle impl = MethodHandles.lookup().findStatic(Upper.class, "rewrite", type);
		ctx.metrics().count("upper.installed", 1);
		int slot = ctx.hook("greet", impl, MethodHandles.identity(String.class));

		ctx.transform("com/test/Greeter", new ClassFileTransformer() {
			@Override
			public byte[] transform(ClassLoader loader, String name, Class<?> redefining,
						ProtectionDomain domain, byte[] bytes) {
				String flag = System.getProperty("test.break");

				if (flag != null && new File(flag).exists())
					throw new IllegalStateException("asked to break");
				return rewrite(bytes, slot);
			}
		});
		for (Class<?> c : ctx.instrumentation().getAllLoadedClasses())
			if (c.getName().equals("com.test.Greeter"))
				ctx.retransform(c);
	}

	@Override
	public void uninstall() {
		System.err.println("upper: uninstall " + name);
	}

	private static byte[] rewrite(byte[] bytes, int slot) {
		ClassFile cf = ClassFile.of();
		CodeTransform hook = new CodeTransform() {
			@Override
			public void accept(CodeBuilder b, CodeElement e) {
				if (e instanceof ReturnInstruction r && r.typeKind() == TypeKind.REFERENCE) {
					int local = b.allocateLocal(TypeKind.REFERENCE);

					b.astore(local)
						.loadConstant(slot)
						.invokestatic(HOOKS, "handle", MethodTypeDesc.of(MH, ClassDesc.ofDescriptor("I")))
						.aload(local)
						.invokevirtual(MH, "invokeExact", MethodTypeDesc.of(STRING, STRING));
				}
				b.with(e);
			}
		};

		return cf.transformClass(cf.parse(bytes), ClassTransform.transformingMethodBodies(
			m -> m.methodName().equalsString("greet"), hook));
	}
}

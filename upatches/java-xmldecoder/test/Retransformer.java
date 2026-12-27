// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

import java.lang.instrument.Instrumentation;

/*
 * A second agent, as another vendor's would be: it retransforms the
 * bootstrap classes its options name, separated by commas, which runs
 * every retransformable transformer of the JVM over their original bytes
 * again.
 */
public final class Retransformer {
    private Retransformer() {
    }

    public static void agentmain(String options, Instrumentation inst) throws Exception {
        for (String name : options.split(","))
            inst.retransformClasses(Class.forName(name, false, null));
    }
}

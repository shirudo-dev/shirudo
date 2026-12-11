// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.shirudo.execguard;

import java.io.IOException;
import java.util.List;

/**
 * The check ExecGuardAgent copies to the start of the method of
 * java.lang.ProcessBuilder that starts every process. Its bytecode runs inside
 * ProcessBuilder, so it uses java.base classes alone, calls nothing of this
 * package, and is one method; it is built for release 8, so it has no
 * invokedynamic, which the copy cannot carry.
 */
public final class ExecAdvice {
    /** The start of the message of the IOException a refused start throws. */
    public static final String REFUSED = "java-exec guard refused a shell command that ";

    private ExecAdvice() {}

    /**
     * Throws IOException when the program is a shell given a command string
     * with -c, and that string chains or substitutes commands. A wrapper in
     * front of the shell, such as env or nohup, is skipped with its options.
     * Every other start goes on: a program that is not a shell has no shell
     * to inject into, and the operands after the command string are the
     * shell's positional parameters, the safe way to pass it data.
     */
    static void enter(ProcessBuilder builder) throws IOException {
        List<String> command = builder.command();
        int at = 0;
        String shell;
        while (true) {
            if (at >= command.size()) return;
            String program = command.get(at);
            if (program == null) return;
            shell = program.substring(program.lastIndexOf('/') + 1);
            // A program that runs its operands as a command, and its short
            // options that take the next argument as their value.
            String values;
            if (shell.equals("env")) values = "uCS";
            else if (shell.equals("timeout")) values = "sk";
            else if (shell.equals("nice")) values = "n";
            else if (shell.equals("stdbuf")) values = "ioe";
            else if (shell.equals("nohup") || shell.equals("setsid")) values = "";
            else break;
            boolean env = shell.equals("env");
            boolean duration = shell.equals("timeout");
            at++;
            while (at < command.size()) {
                String arg = command.get(at);
                if (arg == null) return;
                if (arg.equals("--")) {
                    at++;
                    break;
                }
                if (arg.startsWith("--")) {
                    at++;
                    if (arg.equals("--unset") || arg.equals("--chdir") || arg.equals("--split-string")
                            || arg.equals("--signal") || arg.equals("--kill-after")
                            || arg.equals("--adjustment") || arg.equals("--input")
                            || arg.equals("--output") || arg.equals("--error")) at++;
                    continue;
                }
                if (arg.startsWith("-") && arg.length() > 1) {
                    at++;
                    if (arg.length() == 2 && values.indexOf(arg.charAt(1)) >= 0) at++;
                    continue;
                }
                if (env && arg.indexOf('=') > 0) {
                    at++;
                    continue;
                }
                if (duration) {
                    duration = false;
                    at++;
                    continue;
                }
                break;
            }
        }
        if (!(shell.equals("sh") || shell.equals("bash") || shell.equals("dash")
                || shell.equals("zsh") || shell.equals("ksh") || shell.equals("ksh93")
                || shell.equals("ash") || shell.equals("mksh") || shell.equals("lksh")
                || shell.equals("yash") || shell.equals("posh"))) return;
        // The options before the first operand: -c in a cluster such as -lc
        // makes that operand the command string; -o, -O, --rcfile and
        // --init-file take the next argument as their value.
        boolean commandString = false;
        String script = null;
        int i = at + 1;
        while (i < command.size()) {
            String arg = command.get(i);
            i++;
            if (arg == null) return;
            if (arg.equals("--")) {
                if (i < command.size()) script = command.get(i);
                break;
            }
            if (arg.startsWith("--")) {
                if (arg.equals("--rcfile") || arg.equals("--init-file")) i++;
                continue;
            }
            if ((arg.startsWith("-") || arg.startsWith("+")) && arg.length() > 1) {
                if (arg.charAt(0) == '-' && arg.indexOf('c') > 0) commandString = true;
                if (arg.indexOf('o') > 0 || arg.indexOf('O') > 0) i++;
                continue;
            }
            script = arg;
            break;
        }
        if (!commandString || script == null) return;
        String what = null;
        // $( and backquotes substitute commands, and so do the process
        // substitutions <( and >( of bash, zsh, ksh and yash.
        if (script.indexOf('`') >= 0 || script.contains("$(")
                || script.contains("<(") || script.contains(">(")) {
            what = "substitutes commands";
        } else {
            // zsh's =( at the start of a word; a=( and a+=( assign an array.
            for (int j = script.indexOf("=("); j >= 0; j = script.indexOf("=(", j + 1)) {
                char before = j > 0 ? script.charAt(j - 1) : ' ';
                if (!(Character.isLetterOrDigit(before) || before == '_' || before == ']' || before == '+')) {
                    what = "substitutes commands";
                    break;
                }
            }
        }
        if (what != null) {
            // Refused below.
        } else if (script.indexOf(';') >= 0 || script.indexOf('\n') >= 0) {
            what = "chains commands";
        } else if (script.indexOf('|') >= 0) {
            what = "pipes or backgrounds commands";
        } else {
            // An & of a redirection, as in 2>&1, <&3 or &>file, starts no
            // command.
            for (int j = script.indexOf('&'); j >= 0; j = script.indexOf('&', j + 1)) {
                char before = j > 0 ? script.charAt(j - 1) : ' ';
                char after = j + 1 < script.length() ? script.charAt(j + 1) : ' ';
                if (before != '>' && before != '<' && after != '>') {
                    what = "pipes or backgrounds commands";
                    break;
                }
            }
        }
        if (what == null) return;
        // The shell is one of the names above and what one of three phrases:
        // nothing of the command, which is the attacker's text, is printed.
        System.err.println(REFUSED + what + ": " + shell + " -c");
        throw new IOException(REFUSED + what + ": " + shell + " -c");
    }
}

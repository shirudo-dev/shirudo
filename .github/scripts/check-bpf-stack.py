#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

"""Check that no BPF program of an object needs more stack than a limit.

check-bpf-stack.py [--limit <bytes>] [--all] <object.o>...

The verifier adds up the stack of a program and of every function it
calls, BPF-to-BPF calls and callbacks alike, rounding each frame up to
32 bytes, and refuses the program when the deepest chain passes 512
bytes. The riscv64 JIT allows no more, where x86-64 and arm64 allow
more, so a program that grows past it fails only once a riscv64 target
loads it. This reads the same sum from the object: a function's frame
is its deepest access below r10, its callees are the targets of its
pseudo-calls and the functions it takes the address of. A pointer into
the frame that a register carries, r10 plus a constant, counts too.

Each program over the limit is printed with its chain, and with --all
every program. Exit status: 0 when every program fits, 1 when one does
not, 2 for wrong usage or an object llvm-objdump cannot read.

  LLVM_OBJDUMP    the llvm-objdump to run. Default: llvm-objdump.
"""

import argparse
import os
import re
import subprocess
import sys

SECTION = re.compile(r"^Disassembly of section (\S+):$")
FUNCTION = re.compile(r"^([0-9a-f]+) <([^>]+)>:$")
INSN = re.compile(r"^\s*(\d+):\s+((?:[0-9a-f]{2} ){7}[0-9a-f]{2})\s*(.*)$")
RELOC = re.compile(r"^\s+[0-9a-f]+:\s+(R_BPF_64_32|R_BPF_64_64)\s+(\S+)$")
ACCESS = re.compile(r"\(r(\d+) ([+-]) 0x([0-9a-f]+)\)")
COPY = re.compile(r"^r(\d+) = r(\d+)$")
ADD = re.compile(r"^r(\d+) \+= (-?)0x([0-9a-f]+)$")
WRITE = re.compile(r"^[rw](\d+) (?:[-+*/%&|^]|<<|>>|s>>)?=")
LD_IMM64 = re.compile(r"= (-?0x[0-9a-f]+|-?\d+) ll$")
FRAME_MIN = 32


def frame_bytes(depth):
    """What the verifier charges for a frame: whole 32-byte slots, one
    at least."""
    return max(FRAME_MIN, -(-depth // FRAME_MIN) * FRAME_MIN)


def imm32(raw):
    return int.from_bytes(bytes.fromhex("".join(raw[4:8])), "little",
                          signed=True)


def below_r10(regs, text):
    """How far below r10 an instruction reaches, directly or through a
    register that holds r10 plus a constant, as regs maps them; regs is
    updated for the registers the instruction writes."""
    depth = 0
    for reg, sign, off in ACCESS.findall(text):
        if int(reg) in regs:
            at = regs[int(reg)] + (int(off, 16) if sign == "+" else -int(off, 16))
            depth = max(depth, -at)
    m = COPY.match(text)
    if m:
        dst, src = int(m.group(1)), int(m.group(2))
        if src in regs:
            regs[dst] = regs[src]
        else:
            regs.pop(dst, None)
        return depth
    m = ADD.match(text)
    if m and int(m.group(1)) in regs:
        dst = int(m.group(1))
        regs[dst] += -int(m.group(3), 16) if m.group(2) else int(m.group(3), 16)
        return max(depth, -regs[dst])
    if text.startswith("call"):
        # A call leaves r0 to r5 to the callee.
        for reg in range(6):
            regs.pop(reg, None)
        return depth
    m = WRITE.match(text)
    if m and int(m.group(1)) != 10 and not text.startswith(f"r{m.group(1)} += r"):
        # Adding a register keeps a pointer into the same frame; any
        # other write replaces it.
        regs.pop(int(m.group(1)), None)
    return depth


def functions(objdump, path):
    """Each function of path: its section, its deepest access below r10
    and the functions it calls or takes the address of."""
    out = subprocess.run([objdump, "-dr", path], capture_output=True,
                         text=True, check=True).stdout
    at = {}         # (section, first instruction) -> name
    funcs = {}      # name -> [section, depth, targets]
    section = name = None
    insn = None     # (index, raw bytes, text) of the last instruction
    guess = None    # the PC-relative target of that pseudo-call
    for line in out.splitlines():
        m = SECTION.match(line)
        if m:
            section = m.group(1)
            continue
        m = FUNCTION.match(line)
        if m:
            name = m.group(2)
            at[(section, int(m.group(1), 16) // 8)] = name
            funcs[name] = [section, 0, set()]
            regs = {10: 0}
            continue
        if name is None:
            continue
        m = RELOC.match(line)
        if m:
            kind, symbol = m.groups()
            targets = funcs[name][2]
            # A relocated call is not PC-relative after all.
            targets.discard(guess)
            if kind == "R_BPF_64_32" and symbol == ".text":
                targets.add((".text", imm32(insn[1]) + 1))
            elif kind == "R_BPF_64_32":
                # A function of the object, or a kfunc with no frame.
                targets.add(symbol)
            elif symbol == ".text":
                imm = LD_IMM64.search(insn[2])
                if imm:
                    targets.add((".text", int(imm.group(1), 0) // 8))
            guess = None
            continue
        guess = None
        m = INSN.match(line)
        if not m:
            continue
        insn = (int(m.group(1)), m.group(2).split(), m.group(3))
        raw = insn[1]
        # A pseudo-call to a function of the same section carries no
        # relocation: its imm counts from the next instruction.
        if raw[0] == "85" and raw[1] == "10":
            guess = (section, insn[0] + imm32(raw) + 1)
            funcs[name][2].add(guess)
        funcs[name][1] = max(funcs[name][1], below_r10(regs, insn[2]))
    for f in funcs.values():
        f[2] = {at.get(t, t) if isinstance(t, tuple) else t for t in f[2]}
        f[2] = {t for t in f[2] if t in funcs}
    return funcs


def deepest(funcs, name, chain=()):
    """The deepest chain from name, as (bytes, [name, callee, ...])."""
    if name in chain:
        raise ValueError("recursion through " + " -> ".join(chain + (name,)))
    best = (0, [])
    for callee in sorted(funcs[name][2]):
        best = max(best, deepest(funcs, callee, chain + (name,)),
                   key=lambda b: b[0])
    return frame_bytes(funcs[name][1]) + best[0], [name] + best[1]


def main():
    parser = argparse.ArgumentParser(
        description="Check the stack of the BPF programs of objects.")
    parser.add_argument("--limit", type=int, default=512)
    parser.add_argument("--all", action="store_true",
                        help="print every program, not only those over")
    parser.add_argument("objects", nargs="+", metavar="object.o")
    args = parser.parse_args()
    objdump = os.environ.get("LLVM_OBJDUMP", "llvm-objdump")
    over = 0
    for path in args.objects:
        try:
            funcs = functions(objdump, path)
        except (OSError, subprocess.CalledProcessError) as e:
            print(f"check-bpf-stack: {path}: {e}", file=sys.stderr)
            return 2
        for name, (section, _, _) in funcs.items():
            if section == ".text":
                continue
            try:
                depth, chain = deepest(funcs, name)
            except ValueError as e:
                print(f"{path}: {section} {name}: {e}")
                over += 1
                continue
            if depth > args.limit or args.all:
                print(f"{path}: {section} {name}: {depth} bytes"
                      f" ({' -> '.join(chain)})"
                      f"{' over ' + str(args.limit) if depth > args.limit else ''}")
            over += depth > args.limit
    return 1 if over else 0


if __name__ == "__main__":
    sys.exit(main())

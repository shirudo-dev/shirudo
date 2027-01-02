// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//go:build !bpf_not_x86_64

package bpf

// PtRegsX86 is struct pt_regs of x86-64, the context of a kprobe or
// uprobe program: ctx converts to *PtRegsX86. The layout is part of the
// kernel's ABI. A function's first six arguments are in Di, Si, Dx, Cx,
// R8 and R9. Narrow each to the argument's type: the upper bits of a
// register that holds a narrower argument are not defined. A uprobe
// program can write Ax and Ip. In a build for the kernel header of another
// architecture the type is undefined.
type PtRegsX86 struct {
	R15, R14, R13, R12, Bp, Bx uint64
	R11, R10, R9, R8           uint64
	Ax, Cx, Dx, Si, Di         uint64
	OrigAx, Ip, Cs, Flags      uint64
	Sp, Ss                     uint64
}

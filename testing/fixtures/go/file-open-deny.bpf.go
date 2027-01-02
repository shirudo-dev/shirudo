// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// An lsm/file_open program that refuses the opens of one user with
// EPERM: the tasks whose real user ID the .rodata setting deny_uid
// holds. With deny_uid 0, the value in this file, it refuses no open. An
// open it does not refuse gets what an earlier LSM program decided.
//
// The refusal is scoped because shirudo opens files too: a program that
// refused every open would stop the load from being recorded and the
// upatch from being unloaded.
package main

import (
	"runtime/volatile"
	"unsafe"

	"github.com/shirudo-dev/shirudo/bpf/go"
)

// A [[upatches.rodata]] entry with symbol = "deny_uid" sets it, in a
// Beefile that names the object built from this file as its source.
//
//go:section .rodata
//go:linkname denyUID deny_uid
var denyUID uint32

//go:section lsm/file_open
//export deny_file_open
func denyFileOpen(ctx unsafe.Pointer) int32 {
	uid := volatile.LoadUint32(&denyUID)
	if uid != 0 && uint32(bpf.GetCurrentUidGid()) == uid {
		return -bpf.EPERM
	}
	// file_open takes one argument; the result so far follows it.
	return int32(bpf.Arg(ctx, 1))
}

func main() {}

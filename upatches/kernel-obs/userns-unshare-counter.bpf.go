// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Count calls to unshare that request a new user namespace.
package main

import (
	"runtime/volatile"
	"unsafe"

	"github.com/shirudo-dev/shirudo/bpf/go"
)

const cloneNewUser = 0x10000000

//go:section .rodata
//go:linkname unshareDecoder userns_unshare_decoder
var unshareDecoder = bpf.LuaDecoder("userns-unshare-counter", "userns_unshare",
	"decoders/userns_unshare.lua", bpf.DecoderExportMetric)

type countMap struct {
	type_       *[bpf.MapTypePercpuArray]int32
	max_entries *[1]int32
	key         *uint32
	value       *uint64
}

//go:section .maps
//go:linkname unshares userns_unshare
var unshares countMap

//go:section fentry/ksys_unshare
//export count_userns_unshare
func countUsernsUnshare(ctx unsafe.Pointer) int32 {
	if bpf.Arg(ctx, 0)&cloneNewUser == 0 {
		return 0
	}
	key := uint32(0)
	count := (*uint64)(bpf.MapLookupElem(unsafe.Pointer(&unshares), unsafe.Pointer(&key)))
	if count != nil {
		*count++
	}
	return 0
}

// The build reads the manifest from the object, no program does, and this
// keeps it there.
func main() { volatile.LoadUint32(&unshareDecoder.Magic) }

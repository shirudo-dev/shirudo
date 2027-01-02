// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Counts the execs of each process in a hash map keyed by its PID, with
// who ran the last one, where and when. The element goes when the last
// thread of the process exits. exec_drops counts the execs and exits the
// map could not take.
//
// The kernel skips a run of forget_exit that would interrupt another on
// the same CPU. The element then stays, and a process that later gets
// the same PID continues its count.
package main

import (
	"unsafe"

	"github.com/shirudo-dev/shirudo/bpf/go"
)

type execInfo struct {
	firstNs uint64
	lastNs  uint64
	uidGid  uint64
	execs   uint32
	cpu     uint32
	oldPid  uint32
	_       uint32
	comm    [bpf.TaskCommLen]byte
}

type execMap struct {
	type_       *[bpf.MapTypeHash]int32
	max_entries *[4096]int32
	key         *uint32
	value       *execInfo
}

//go:section .maps
//go:linkname execs execs
var execs execMap

type dropMap struct {
	type_       *[bpf.MapTypeArray]int32
	max_entries *[1]int32
	key         *uint32
	value       *uint64
}

//go:section .maps
//go:linkname drops exec_drops
var drops dropMap

func dropped() {
	key := uint32(0)
	if n := (*uint64)(bpf.MapLookupElem(unsafe.Pointer(&drops), unsafe.Pointer(&key))); n != nil {
		bpf.FetchAddUint64(n, 1)
	}
}

func lookup(tgid *uint32) *execInfo {
	return (*execInfo)(bpf.MapLookupElem(unsafe.Pointer(&execs), unsafe.Pointer(tgid)))
}

//go:section tp_btf/sched_process_exec
//export count_exec
func countExec(ctx unsafe.Pointer) int32 {
	tgid := uint32(bpf.GetCurrentPidTgid() >> 32)
	now := bpf.KtimeGetBootNs()
	info := lookup(&tgid)
	if info == nil {
		fresh := execInfo{firstNs: now}
		ret := bpf.MapUpdateElem(unsafe.Pointer(&execs), unsafe.Pointer(&tgid),
			unsafe.Pointer(&fresh), bpf.NoExist)
		if ret != 0 && ret != -bpf.EEXIST {
			dropped()
			return 0
		}
		info = lookup(&tgid)
		if info == nil {
			dropped()
			return 0
		}
	}
	bpf.FetchAddUint32(&info.execs, 1)
	info.lastNs = now
	info.uidGid = bpf.GetCurrentUidGid()
	info.cpu = bpf.GetSmpProcessorID()
	info.oldPid = uint32(bpf.Arg(ctx, 1))
	bpf.GetCurrentComm(&info.comm)
	return 0
}

// The process ID of the current task, and whether the map has an element
// for it. Out of line, so that the object holds a function whose two
// results fit in 8 bytes: llc returns them in r0 and r2.
//
//go:noinline
func counted() (tgid uint32, found bool) {
	tgid = uint32(bpf.GetCurrentPidTgid() >> 32)
	return tgid, lookup(&tgid) != nil
}

// sched_process_exit runs for every thread that exits. Its second
// argument, group_dead, is true for the last thread of the process,
// which need not be the thread group leader.
//
//go:section tp_btf/sched_process_exit
//export forget_exit
func forgetExit(ctx unsafe.Pointer) int32 {
	if uint8(bpf.Arg(ctx, 1)) == 0 {
		return 0
	}
	// A process that never ran exec while the upatch was loaded has no
	// element.
	tgid, found := counted()
	if !found {
		return 0
	}
	ret := bpf.MapDeleteElem(unsafe.Pointer(&execs), unsafe.Pointer(&tgid))
	if ret != 0 && ret != -bpf.ENOENT {
		dropped()
	}
	return 0
}

func main() {}

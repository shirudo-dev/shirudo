// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// The JVMs that run on the host, and the agents of the Java upatches each
// of them opened. Nothing in this upatch enforces. The table, its
// serialized form and the order of every access to it are those of
// java-watch.bpf.c.
package main

import (
	"runtime/volatile"
	"unsafe"

	"github.com/shirudo-dev/shirudo/bpf/go"
)

const (
	protExec = 0x4
	vmExec   = 0x4

	capacity   = 512
	hashShift  = 23 // 32 - log2(capacity)
	steps      = 16
	nrAgents   = 4
	nameLen    = 40
	nameWords  = nameLen / 8
	arenaPages = 40
	pageSize   = 4096
)

// A slot's seq holds its state in the low two bits and its generation
// above them. Freeing a slot moves it to the next generation, so a reader
// that sees the same seq before and after reading the fields read one JVM.
const (
	slotFree    = 0
	slotClaimed = 1
	slotLive    = 2
	stateMask   = 3
	genStep     = 4
)

// The state of a process's reference to its slot.
const (
	refNone     = 0
	refClaiming = 1
	refReady    = 2
	refFailed   = 3
	refEnded    = 4
)

// The serialized form, which decoders/jvms.lua reads.
const (
	pageMagic   = 0x534d564a // "JVMS", little endian
	pageVersion = 1
	headerSize  = 64
	recordSize  = 256
	perPage     = bpf.SerialChunkPayload/recordSize - 1

	recPresent    = 1 << 0
	recMoreAgents = 1 << 1
	recScanned    = 1 << 2
	recNameCut    = 1 << 8 // shifted left by the agent's place
)

type agent struct {
	ino     uint64
	ready   uint32
	nameCut uint32
	name    [nameWords]uint64
}

type slot struct {
	seq        uint64
	tgid       uint32
	euid       uint32
	startNs    uint64
	cgroup     uint64
	seenNs     uint64
	mntNs      uint32
	jvmDev     uint32
	jvmIno     uint64
	moreAgents uint32
	scanned    uint32
	agents     [nrAgents]agent
}

type table struct {
	overflow    uint32
	scanSkipped uint32
	slots       [capacity]slot
}

const (
	tableSize  = unsafe.Sizeof(table{})
	tablePages = (tableSize + pageSize - 1) / pageSize
	slotSize   = unsafe.Sizeof(slot{})
	agentSize  = unsafe.Sizeof(agent{})

	offOverflow    = unsafe.Offsetof(table{}.overflow)
	offScanSkipped = unsafe.Offsetof(table{}.scanSkipped)
	offSlots       = unsafe.Offsetof(table{}.slots)

	offSeq        = unsafe.Offsetof(slot{}.seq)
	offTgid       = unsafe.Offsetof(slot{}.tgid)
	offEuid       = unsafe.Offsetof(slot{}.euid)
	offStartNs    = unsafe.Offsetof(slot{}.startNs)
	offCgroup     = unsafe.Offsetof(slot{}.cgroup)
	offSeenNs     = unsafe.Offsetof(slot{}.seenNs)
	offMntNs      = unsafe.Offsetof(slot{}.mntNs)
	offJvmDev     = unsafe.Offsetof(slot{}.jvmDev)
	offJvmIno     = unsafe.Offsetof(slot{}.jvmIno)
	offMoreAgents = unsafe.Offsetof(slot{}.moreAgents)
	offScanned    = unsafe.Offsetof(slot{}.scanned)
	offAgents     = unsafe.Offsetof(slot{}.agents)

	offIno     = unsafe.Offsetof(agent{}.ino)
	offReady   = unsafe.Offsetof(agent{}.ready)
	offNameCut = unsafe.Offsetof(agent{}.nameCut)
	offName    = unsafe.Offsetof(agent{}.name)
)

// Each line fails to compile when its two sides do not fit.
const (
	_ uint    = capacity - 1<<(32-hashShift)
	_ uint    = 1<<(32-hashShift) - capacity
	_ uintptr = arenaPages - tablePages
	_ uint    = recordSize - headerSize - nrAgents*(8+nameLen)
	_ uint    = headerSize + nrAgents*(8+nameLen) - recordSize
)

type ref struct {
	seq   uint64
	idx   uint32
	state uint32
}

type scratch struct {
	label [bpf.LabelLen]byte
}

// A JVM to record: the hook's mapping thread, or a process the scan found.
type found struct {
	task    unsafe.Pointer
	leader  unsafe.Pointer
	jvmIno  uint64
	jvmDev  uint32
	scanned uint32
}

type arenaMap struct {
	type_       *[bpf.MapTypeArena]int32
	map_flags   *[bpf.FMmapable]int32
	max_entries *[arenaPages]int32
	map_extra   *[bpf.ArenaMapExtra]byte
}

//go:section .maps
//go:linkname arena obs_i_arena
var arena arenaMap

// Kept on the thread group leader: every thread of a JVM finds its slot.
type refMap struct {
	type_     *[bpf.MapTypeTaskStorage]int32
	map_flags *[bpf.FNoPrealloc]int32
	key       *int32
	value     *ref
}

//go:section .maps
//go:linkname refs obs_i_jvm_task
var refs refMap

// GetFileXattr sleeps and reads into map memory, never the stack.
type scratchMap struct {
	type_     *[bpf.MapTypeTaskStorage]int32
	map_flags *[bpf.FNoPrealloc]int32
	key       *int32
	value     *scratch
}

//go:section .maps
//go:linkname scratches obs_i_jvm_scr
var scratches scratchMap

// The table lives in the arena; this map carries its name.
type nameMap struct {
	type_       *[bpf.MapTypeArray]int32
	max_entries *[1]int32
	key         *uint32
	value       *uint8
}

//go:section .maps
//go:linkname jvms jvms
var jvms nameMap

type serMap struct {
	type_       *[bpf.MapTypeArray]int32
	max_entries *[1]int32
	key         *uint32
	value       *bpf.SerialChunk
}

//go:section .maps
//go:linkname ser shirudo_ser
var ser serMap

//go:section .rodata
//go:linkname jvmsDecoder jvms_decoder
var jvmsDecoder = bpf.LuaDecoder("java-watch", "jvms", "decoders/jvms.lua",
	bpf.DecoderExportLog)

// The arena address of the table, 0 until shirudo_test__java_watch runs.
//
//go:linkname tableAddr jw_table
var tableAddr uint64

//export core_load.task_struct.group_leader
func taskLeader(task unsafe.Pointer) unsafe.Pointer

//export core_load.task_struct.tgid
func taskTgid(task unsafe.Pointer) uint32

//export core_load.task_struct.start_boottime
func taskStart(task unsafe.Pointer) uint64

//export core_load.task_struct.mm
func taskMm(task unsafe.Pointer) unsafe.Pointer

//export core_read.task_struct.real_cred
func taskCred(task unsafe.Pointer) unsafe.Pointer

//export core_read.cred.euid.val
func credEuid(cred unsafe.Pointer) uint32

//export core_read.task_struct.cgroups
func taskCgroups(task unsafe.Pointer) unsafe.Pointer

//export core_read.css_set.dfl_cgrp
func cssCgroup(set unsafe.Pointer) unsafe.Pointer

//export core_read.cgroup.kn
func cgroupNode(cgroup unsafe.Pointer) unsafe.Pointer

//export core_read.kernfs_node.id
func nodeID(kn unsafe.Pointer) uint64

//export core_read.task_struct.nsproxy
func taskNsproxy(task unsafe.Pointer) unsafe.Pointer

//export core_read.nsproxy.mnt_ns
func nsproxyMnt(ns unsafe.Pointer) unsafe.Pointer

//export core_read.mnt_namespace.ns.inum
func mntInum(ns unsafe.Pointer) uint32

//export core_read.task_struct.signal
func taskSignal(task unsafe.Pointer) unsafe.Pointer

//export core_read.signal_struct.live.counter
func signalLive(signal unsafe.Pointer) uint32

//export core_load.vm_area_struct.vm_file
func vmaFile(vma unsafe.Pointer) unsafe.Pointer

//export core_load.vm_area_struct.vm_flags
func vmaFlags(vma unsafe.Pointer) uint64

//export core_load.file.f_path.dentry
func fileDentry(file unsafe.Pointer) unsafe.Pointer

//export core_read.file.f_inode
func fileInode(file unsafe.Pointer) unsafe.Pointer

//export core_read.inode.i_ino
func inodeIno(inode unsafe.Pointer) uint64

//export core_read.inode.i_sb
func inodeSb(inode unsafe.Pointer) unsafe.Pointer

//export core_read.super_block.s_dev
func sbDev(sb unsafe.Pointer) uint32

//export core_read.dentry.d_name.len
func dentryLen(dentry unsafe.Pointer) uint32

//export core_read.dentry.d_name.name
func dentryName(dentry unsafe.Pointer) unsafe.Pointer

//export core_read.dentry.d_parent
func dentryParent(dentry unsafe.Pointer) unsafe.Pointer

func loadTable() uint64 {
	return volatile.LoadUint64(&tableAddr)
}

// tableAt returns the two counters in front of the slots.
func tableAt(t uint64) bpf.Arena {
	return bpf.NewArena(unsafe.Pointer(&arena), uintptr(t), offSlots)
}

func slotAt(t uint64, idx uint32) uintptr {
	return uintptr(t) + offSlots + uintptr(idx&(capacity-1))*slotSize
}

func slotArena(addr uintptr) bpf.Arena {
	return bpf.NewArena(unsafe.Pointer(&arena), addr, slotSize)
}

func agentArena(slot uintptr, i uintptr) bpf.Arena {
	return bpf.NewArena(unsafe.Pointer(&arena), slot+offAgents+i*agentSize, agentSize)
}

func refOf(task unsafe.Pointer, flags uint64) *ref {
	return (*ref)(bpf.TaskStorageGet(unsafe.Pointer(&refs), task, flags))
}

// nameIs reports whether the name of dentry is want, of at most 16 bytes.
func nameIs(dentry unsafe.Pointer, want string) bool {
	if dentry == nil || dentryLen(dentry) != uint32(len(want)) {
		return false
	}
	name := dentryName(dentry)
	var buf [16]byte
	if name == nil || bpf.ProbeReadKernel(unsafe.Pointer(&buf), uint32(len(want)), name) != 0 {
		return false
	}
	for i := 0; i < len(want); i++ {
		if buf[i] != want[i] {
			return false
		}
	}
	return true
}

func isLibjvm(file unsafe.Pointer) bool {
	return nameIs(fileDentry(file), "libjvm.so")
}

// inAgentDir reports a jar shirudo installed: <name>.jar in
// /run/shirudo-java.
func inAgentDir(file unsafe.Pointer) bool {
	dentry := fileDentry(file)
	if dentry == nil {
		return false
	}
	n := dentryLen(dentry)
	if n < 5 {
		return false
	}
	name := dentryName(dentry)
	var tail [4]byte
	if name == nil ||
		bpf.ProbeReadKernel(unsafe.Pointer(&tail), 4, unsafe.Add(name, uintptr(n)-4)) != 0 {
		return false
	}
	if tail[0] != '.' || tail[1] != 'j' || tail[2] != 'a' || tail[3] != 'r' {
		return false
	}
	return nameIs(dentryParent(dentry), "shirudo-java")
}

// sealed reports whether file carries the seal label. Only a task with
// shirudo's runtime authority can set it, so a labeled jar is one shirudo
// wrote, wherever root mounts a copy.
func sealed(task, file unsafe.Pointer) bool {
	s := (*scratch)(bpf.TaskStorageGet(unsafe.Pointer(&scratches), task, bpf.StorageGetFCreate))
	if s == nil {
		return false
	}
	return bpf.GetFileXattr(file, bpf.XattrSeal, unsafe.Pointer(&s.label), bpf.LabelLen) == bpf.LabelLen
}

func fill(s uintptr, f *found) {
	a := slotArena(s)
	a.StoreUint32(offTgid, taskTgid(f.leader))
	a.StoreUint32(offEuid, credEuid(taskCred(f.task)))
	a.StoreUint64(offStartNs, taskStart(f.leader))
	a.StoreUint64(offCgroup, nodeID(cgroupNode(cssCgroup(taskCgroups(f.task)))))
	a.StoreUint64(offSeenNs, bpf.KtimeGetBootNs())
	a.StoreUint32(offMntNs, mntInum(nsproxyMnt(taskNsproxy(f.task))))
	a.StoreUint32(offJvmDev, f.jvmDev)
	a.StoreUint64(offJvmIno, f.jvmIno)
	a.StoreUint32(offMoreAgents, 0)
	a.StoreUint32(offScanned, f.scanned)
	for i := uintptr(0); i < nrAgents; i++ {
		ag := agentArena(s, i)
		ag.StoreUint64(offIno, 0)
		ag.StoreUint32(offReady, 0)
		ag.StoreUint32(offNameCut, 0)
	}
}

// free fails when the slot has been freed since, so a slot is freed once.
func free(idx uint32, seq uint64) bool {
	t := loadTable()
	if t == 0 || seq&stateMask != slotLive {
		return false
	}
	next := seq&^stateMask + genStep
	old, ok := slotArena(slotAt(t, idx)).CompareAndSwapUint64(offSeq, seq, next)
	return ok && old == seq
}

// leave gives up a claim, unless an exit or an exec ended the reference
// first.
func leave(r *ref, state uint32) bool {
	return bpf.CompareAndSwapUint32(&r.state, refClaiming, state) == refClaiming
}

func hash(tgid uint32) uint32 {
	return tgid * 0x9e3779b1 >> hashShift
}

// claim writes the fields while the slot is claimed, then publishes them
// with a release store of its seq, which the serializer loads with
// acquire. The reference goes READY by compare-and-swap: a process the
// scan claims for can exit or exec meanwhile, and its hook then ends the
// reference instead, which leaves the slot to be freed here.
func claim(f *found, r *ref) {
	t := loadTable()
	// A hook that runs before the table exists leaves the claim to the
	// next one.
	if t == 0 {
		leave(r, refNone)
		return
	}
	start := hash(taskTgid(f.leader))
	for i := uint32(0); i < steps; i++ {
		idx := (start + i) & (capacity - 1)
		s := slotAt(t, idx)
		a := slotArena(s)
		seq, ok := a.LoadUint64(offSeq)
		if !ok || seq&stateMask != slotFree {
			continue
		}
		if old, _ := a.CompareAndSwapUint64(offSeq, seq, seq+slotClaimed); old != seq {
			continue
		}
		fill(s, f)
		a.StoreReleaseUint64(offSeq, seq+slotLive)

		r.idx = idx
		r.seq = seq + slotLive
		if !leave(r, refReady) {
			free(idx, seq+slotLive)
		}
		return
	}
	tableAt(t).FetchAddUint32(offOverflow, 1)
	leave(r, refFailed)
}

// endRef runs when the process exits or executes another program. A claim
// in flight finds the reference ENDED and frees what it took; a failed
// compare-and-swap orders nothing, so READY is read again with acquire
// before idx and seq.
func endRef(r *ref) {
	if bpf.CompareAndSwapUint32(&r.state, refClaiming, refEnded) == refClaiming {
		return
	}
	if bpf.LoadAcquireUint32(&r.state) == refReady {
		free(r.idx, r.seq)
	}
}

// freeProcess finds the slot by the identity a new leader inherits: a
// thread other than the leader that execs becomes the leader, and the old
// leader goes with the reference.
func freeProcess(tgid uint32, startNs uint64) {
	t := loadTable()
	if t == 0 {
		return
	}
	start := hash(tgid)
	for i := uint32(0); i < steps; i++ {
		idx := (start + i) & (capacity - 1)
		a := slotArena(slotAt(t, idx))
		seq, _ := a.LoadAcquireUint64(offSeq)
		if seq&stateMask != slotLive {
			continue
		}
		slotTgid, _ := a.LoadUint32(offTgid)
		slotStart, _ := a.LoadUint64(offStartNs)
		if slotTgid == tgid && slotStart == startNs {
			free(idx, seq)
		}
	}
}

func taskRef(task unsafe.Pointer) (idx uint32, seq uint64, ready bool) {
	bpf.RcuReadLock()
	r := refOf(taskLeader(task), 0)
	if r != nil && bpf.LoadAcquireUint32(&r.state) == refReady {
		idx = r.idx
		seq = r.seq
		ready = true
	}
	bpf.RcuReadUnlock()
	return
}

func agentName(ag bpf.Arena, file unsafe.Pointer) {
	var name [nameWords]uint64
	dentry := fileDentry(file)
	if src := dentryName(dentry); src != nil {
		bpf.ProbeReadKernelStr(unsafe.Pointer(&name), nameLen, src)
	}
	if dentryLen(dentry) >= nameLen {
		ag.StoreUint32(offNameCut, 1)
	}
	for i := uintptr(0); i < nameWords; i++ {
		ag.StoreUint64(offName+i*8, name[i])
	}
}

// addAgent takes the first free entry by compare-and-swap of its inode,
// because the threads of a JVM open jars at once, and publishes the name
// with a release store of ready.
func addAgent(idx uint32, seq uint64, file unsafe.Pointer) {
	t := loadTable()
	if t == 0 {
		return
	}
	s := slotAt(t, idx)
	a := slotArena(s)
	if cur, _ := a.LoadUint64(offSeq); cur != seq {
		return
	}
	ino := inodeIno(fileInode(file))
	for i := uintptr(0); i < nrAgents; i++ {
		ag := agentArena(s, i)
		cur, _ := ag.LoadUint64(offIno)
		if cur == ino {
			return
		}
		if cur != 0 {
			continue
		}
		cur, _ = ag.CompareAndSwapUint64(offIno, 0, ino)
		if cur == ino {
			return
		}
		if cur != 0 {
			continue
		}
		agentName(ag, file)
		ag.StoreReleaseUint32(offReady, 1)
		return
	}
	a.StoreUint32(offMoreAgents, 1)
}

//go:section lsm/mmap_file
//export jw_mmap_file
func mmapFile(ctx unsafe.Pointer) int32 {
	file := bpf.ArgPointer(ctx, 0)
	ret := int32(bpf.Arg(ctx, 4))
	if ret != 0 || file == nil || bpf.Arg(ctx, 2)&protExec == 0 || !isLibjvm(file) {
		return ret
	}
	task := bpf.GetCurrentTaskBtf()
	inode := fileInode(file)
	f := found{
		task:   task,
		leader: taskLeader(task),
		jvmDev: sbDev(inodeSb(inode)),
		jvmIno: inodeIno(inode),
	}
	r := refOf(f.leader, bpf.StorageGetFCreate)
	if r == nil {
		return 0
	}
	// The loader maps each executable segment of libjvm.so on its own.
	if bpf.CompareAndSwapUint32(&r.state, refNone, refClaiming) != refNone {
		return 0
	}
	claim(&f, r)
	return 0
}

//go:section lsm.s/file_open
//export jw_file_open
func fileOpen(ctx unsafe.Pointer) int32 {
	file := bpf.ArgPointer(ctx, 0)
	ret := int32(bpf.Arg(ctx, 1))
	if ret != 0 || file == nil {
		return ret
	}
	task := bpf.GetCurrentTaskBtf()
	idx, seq, ready := taskRef(task)
	if !ready || !inAgentDir(file) || !sealed(task, file) {
		return 0
	}
	addAgent(idx, seq, file)
	return 0
}

// After de_thread(): the task that execs is the leader and alone.
//
//go:section lsm/bprm_committed_creds
//export jw_exec
func exec(ctx unsafe.Pointer) int32 {
	task := bpf.GetCurrentTaskBtf()
	r := refOf(task, 0)
	if r == nil {
		freeProcess(taskTgid(task), taskStart(task))
		return 0
	}
	endRef(r)
	bpf.TaskStorageDelete(unsafe.Pointer(&refs), task)
	return 0
}

//go:section tp_btf/sched_process_exit
//export jw_exit
func exit(ctx unsafe.Pointer) int32 {
	task := bpf.ArgPointer(ctx, 0)
	if uint8(bpf.Arg(ctx, 1)) == 0 || task == nil {
		return 0
	}
	if r := refOf(taskLeader(task), 0); r != nil {
		endRef(r)
	}
	return 0
}

func put16(data unsafe.Pointer, off uintptr, v uint16) { *(*uint16)(unsafe.Add(data, off)) = v }
func put32(data unsafe.Pointer, off uintptr, v uint32) { *(*uint32)(unsafe.Add(data, off)) = v }
func put64(data unsafe.Pointer, off uintptr, v uint64) { *(*uint64)(unsafe.Add(data, off)) = v }

func copy32(rec unsafe.Pointer, to uintptr, a bpf.Arena, from uintptr) {
	v, _ := a.LoadUint32(from)
	put32(rec, to, v)
}

func copy64(rec unsafe.Pointer, to uintptr, a bpf.Arena, from uintptr) {
	v, _ := a.LoadUint64(from)
	put64(rec, to, v)
}

// emitSlot is the seqlock's read side: the fetch-and-add of zero orders
// the field reads before the second read of seq, which a free has changed.
func emitSlot(rec unsafe.Pointer, s uintptr, idx uint32) bool {
	a := slotArena(s)
	seq, _ := a.LoadAcquireUint64(offSeq)
	if seq&stateMask != slotLive {
		return false
	}
	put32(rec, 0, idx)
	copy32(rec, 8, a, offTgid)
	copy32(rec, 12, a, offEuid)
	copy64(rec, 16, a, offStartNs)
	copy64(rec, 24, a, offCgroup)
	copy64(rec, 32, a, offSeenNs)
	copy32(rec, 40, a, offMntNs)
	copy32(rec, 44, a, offJvmDev)
	copy64(rec, 48, a, offJvmIno)

	flags := uint32(recPresent)
	if v, _ := a.LoadUint32(offMoreAgents); v != 0 {
		flags |= recMoreAgents
	}
	if v, _ := a.LoadUint32(offScanned); v != 0 {
		flags |= recScanned
	}
	n := uint32(0)
	for i := uintptr(0); i < nrAgents; i++ {
		ag := agentArena(s, i)
		if ready, _ := ag.LoadAcquireUint32(offReady); ready == 0 {
			continue
		}
		out := unsafe.Add(rec, headerSize+uintptr(n)*(8+nameLen))
		copy64(out, 0, ag, offIno)
		for w := uintptr(0); w < nameWords; w++ {
			copy64(out, 8+w*8, ag, offName+w*8)
		}
		if cut, _ := ag.LoadUint32(offNameCut); cut != 0 {
			flags |= recNameCut << n
		}
		n++
	}
	put32(rec, 4, flags)
	put32(rec, 56, n)
	put32(rec, 60, 0)

	again, _ := a.FetchAddUint64(offSeq, 0)
	return again == seq
}

func emitHeader(data unsafe.Pointer, t uint64) {
	a := tableAt(t)
	put32(data, 0, pageMagic)
	put16(data, 4, pageVersion)
	put16(data, 6, headerSize)
	put16(data, 8, recordSize)
	put16(data, 10, perPage)
	put32(data, 12, capacity)
	copy32(data, 16, a, offOverflow)
	put32(data, 20, nrAgents)
	put64(data, 24, bpf.KtimeGetBootNs())
	copy32(data, 32, a, offScanSkipped)
}

func chunkMeta(ch *bpf.SerialChunk, c *bpf.SerializeCtx, flags, bytes uint32, next uint64) {
	ch.Magic = bpf.SerialMagic
	ch.Version = bpf.SerialVersion
	ch.Flags = flags
	ch.Status = 0
	ch.ChunkIndex = 0
	ch.TotalChunks = 1
	ch.BytesTotal = bytes
	ch.BytesInChunk = bytes
	ch.PageIndex = c.PageIndex
	ch.Reserved = 0
	ch.Cursor = c.Cursor
	ch.NextCursor = next
	ch.InvocationID = c.InvocationID
}

func serialError(ch *bpf.SerialChunk, c *bpf.SerializeCtx, status int32) int32 {
	chunkMeta(ch, c, bpf.SerialFDone, 0, c.Cursor)
	ch.Status = status
	return status
}

// The table is the set of JVMs running now, not an interval of events: a
// read takes nothing away, with or without bpf.SerialCtxFPeek.
//
//go:section syscall
//export shirudo_serialize__jvms
func serializeJvms(ctx unsafe.Pointer) int32 {
	c := (*bpf.SerializeCtx)(ctx)
	if c == nil || c.Magic != bpf.SerialMagic || c.Version != bpf.SerialVersion ||
		c.ChunkPayloadSize != bpf.SerialChunkPayload {
		return -bpf.EINVAL
	}
	key := uint32(0)
	ch := (*bpf.SerialChunk)(bpf.MapLookupElem(unsafe.Pointer(&ser), unsafe.Pointer(&key)))
	if ch == nil {
		return -bpf.ENOMEM
	}
	if c.MaxChunks < 1 || c.Cursor > capacity {
		return serialError(ch, c, -bpf.EINVAL)
	}
	t := loadTable()
	if t == 0 {
		return serialError(ch, c, -bpf.ENOMEM)
	}

	data := unsafe.Pointer(&ch.Data)
	start := uint32(c.Cursor)
	next := uint32(capacity)
	out := uint32(0)
	var it bpf.IterNum
	ret := it.New(int32(start), capacity)
	for {
		i, ok := it.Next()
		if !ok {
			break
		}
		idx := uint32(i)
		if out >= perPage {
			next = idx
			break
		}
		if emitSlot(unsafe.Add(data, uintptr(out+1)*recordSize), slotAt(t, idx), idx) {
			out++
		}
	}
	it.Destroy()
	if ret < 0 {
		return serialError(ch, c, ret)
	}

	flags := uint32(0)
	if next >= capacity {
		flags = bpf.SerialFDone
	}
	emitHeader(data, t)
	chunkMeta(ch, c, flags, (out+1)*recordSize, uint64(next))
	return 0
}

// findLibjvm returns 1 with the libjvm.so p maps executable in f, 0
// without, or an iterator error.
func findLibjvm(p unsafe.Pointer, f *found) int32 {
	var it bpf.IterTaskVMA
	ret := it.New(p, 0)
	for {
		vma := it.Next()
		if vma == nil {
			break
		}
		file := vmaFile(vma)
		if vmaFlags(vma)&vmExec == 0 || file == nil || !isLibjvm(file) {
			continue
		}
		inode := fileInode(file)
		f.jvmDev = sbDev(inodeSb(inode))
		f.jvmIno = inodeIno(inode)
		ret = 1
		break
	}
	it.Destroy()
	return ret
}

// scanProcess claims a slot for p when it maps libjvm.so, as its own hook
// would have.
func scanProcess(t uint64, p unsafe.Pointer) {
	mm := taskMm(p)
	if mm == nil {
		return
	}
	f := found{task: p, leader: p, scanned: 1}
	ret := findLibjvm(p, &f)
	if ret == -bpf.EBUSY {
		tableAt(t).FetchAddUint32(offScanSkipped, 1)
	}
	if ret <= 0 {
		return
	}
	r := refOf(p, bpf.StorageGetFCreate)
	if r == nil {
		tableAt(t).FetchAddUint32(offScanSkipped, 1)
		return
	}
	// A hook that mapped libjvm.so since the attachment has it already.
	if bpf.CompareAndSwapUint32(&r.state, refNone, refClaiming) != refNone {
		return
	}
	// p exited or exec'd before its hook saw the claim.
	if signalLive(taskSignal(p)) == 0 || taskMm(p) != mm {
		leave(r, refNone)
		return
	}
	claim(&f, r)
}

// scan records the JVMs that mapped libjvm.so before the hooks were
// attached. What agents they opened is not known; one they open from now
// on is recorded.
func scan(t uint64) {
	bpf.RcuReadLock()
	var it bpf.IterTask
	it.New(nil, bpf.IterTaskAllProcs)
	for {
		p := it.Next()
		if p == nil {
			break
		}
		scanProcess(t, p)
	}
	it.Destroy()
	bpf.RcuReadUnlock()
}

// Runs once right after attachment: allocates the table and scans the
// processes.
//
//go:section syscall
//export shirudo_test__java_watch
func testJavaWatch(ctx unsafe.Pointer) int32 {
	if loadTable() != 0 {
		return 0
	}
	// TinyGo drops a map no program refers to.
	key := uint32(0)
	bpf.MapLookupElem(unsafe.Pointer(&jvms), unsafe.Pointer(&key))

	t := uint64(bpf.ArenaAllocPages(unsafe.Pointer(&arena), uint32(tablePages)))
	if t == 0 {
		return -bpf.ENOMEM
	}
	bpf.StoreReleaseUint64(&tableAddr, t)
	scan(t)
	return 0
}

// The read keeps the manifest, which no program reads, in the object.
func main() { volatile.LoadUint32(&jvmsDecoder.Magic) }

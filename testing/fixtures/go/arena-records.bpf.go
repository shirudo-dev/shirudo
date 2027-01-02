// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Records of exec kept in the BPF arena recs and rendered by its
// serializer, double-buffered as upatches/kernel-obs/obs_table.h is: the
// test-run program allocates two tables, a tp_btf hook appends to the
// active one, and shirudo_serialize__recs, unless the read peeks, points
// the hooks at the other table, renders the one they left and empties it.
package main

import (
	"unsafe"

	"github.com/shirudo-dev/shirudo/bpf/go"
)

const nrRecs = 64

// A record is published by its ts: a hook that takes its index stores 0
// there first, as obs_table.h clears an entry's used, and stores the time
// last with release ordering. A record whose ts is 0 is one a hook has
// not finished.
type rec struct {
	ts  uint64
	pid uint32
	cpu uint32
}

// count is the number of hook runs that took an index into recs; the
// runs past nrRecs found the table full.
type table struct {
	count uint64
	recs  [nrRecs]rec
}

const (
	pageSize  = 4096
	tableSize = unsafe.Sizeof(table{})
	offCount  = unsafe.Offsetof(table{}.count)
	offRecs   = unsafe.Offsetof(table{}.recs)
	recSize   = unsafe.Sizeof(rec{})
	offTs     = unsafe.Offsetof(rec{}.ts)
	offPid    = unsafe.Offsetof(rec{}.pid)
	offCPU    = unsafe.Offsetof(rec{}.cpu)
	// The header of the rendered records: the number of published
	// ones, the runs that found the table full and the records lost,
	// 32 bits each, and 32 bits of padding.
	headerSize = 16
)

// The words past the two tables that wordsWork uses.
const (
	offScratch  = 2 * tableSize
	scratchSize = 8
)

// Both tables and the scratch words fit in the one page
// shirudo_test__arena allocates; the constant overflows and the build
// fails when they do not.
const _ = pageSize - offScratch - scratchSize

type arenaMap struct {
	type_       *[bpf.MapTypeArena]int32
	map_flags   *[bpf.FMmapable]int32
	max_entries *[1]int32
	map_extra   *[bpf.ArenaMapExtra]byte
}

//go:section .maps
//go:linkname arena recs
var arena arenaMap

type serMap struct {
	type_       *[bpf.MapTypeArray]int32
	max_entries *[1]int32
	key         *uint32
	value       *bpf.SerialChunk
}

//go:section .maps
//go:linkname ser shirudo_ser
var ser serMap

type countMap struct {
	type_       *[bpf.MapTypeArray]int32
	max_entries *[1]int32
	key         *uint32
	value       *uint64
}

// The number of hook runs.
//
//go:section .maps
//go:linkname runs recs_runs
var runs countMap

// The arena address of the table the hooks append to, 0 until
// shirudo_test__arena runs.
//
//go:linkname activeAddr recs_active
var activeAddr uint64

// The arena address of the other table, which only the serializer uses.
//
//go:linkname drainAddr recs_drain
var drainAddr uint64

// What the last drain found after it rendered, and the switch of this
// drain: lost counts runs that took an index for a record no drain
// rendered, full the runs that found their table full. The next drain
// reports them. Only the serializer uses them.
//
//go:linkname lost recs_lost
var lost uint64

//go:linkname full recs_full
var full uint64

// A word of the program for wordsWork.
var scratch uint32

func tableAt(addr uint64) bpf.Arena {
	return bpf.NewArena(unsafe.Pointer(&arena), uintptr(addr), tableSize)
}

// wordsWork reports whether the 32-bit operations of the library, which
// the records do not use, give what they should: on a scratch word of
// the page for the arena, and on a word of the program for the ordered
// load and store.
func wordsWork(page uintptr) bool {
	words := bpf.NewArena(unsafe.Pointer(&arena), page+offScratch, scratchSize)
	if !words.StoreUint32(0, 40) {
		return false
	}
	old, _ := words.FetchAddUint32(0, 2)
	sum, _ := words.LoadUint32(0)
	bpf.StoreReleaseUint32(&scratch, sum)
	return old == 40 && bpf.LoadAcquireUint32(&scratch) == 42
}

//go:section syscall
//export shirudo_test__arena
func shirudoTestArena(ctx unsafe.Pointer) int32 {
	if bpf.LoadAcquireUint64(&activeAddr) != 0 {
		return 0
	}
	// The kernel hands out arena pages zeroed: both tables start empty.
	addr := bpf.ArenaAllocPages(unsafe.Pointer(&arena), 1)
	if addr == 0 {
		return -bpf.ENOMEM
	}
	if !wordsWork(addr) {
		return -bpf.EINVAL
	}
	drainAddr = uint64(addr) + uint64(tableSize)
	bpf.StoreReleaseUint64(&activeAddr, uint64(addr))
	return 0
}

//go:section tp_btf/sched_process_exec
//export record_exec
func recordExec(ctx unsafe.Pointer) int32 {
	key := uint32(0)
	if n := (*uint64)(bpf.MapLookupElem(unsafe.Pointer(&runs), unsafe.Pointer(&key))); n != nil {
		bpf.FetchAddUint64(n, 1)
	}
	addr := bpf.LoadAcquireUint64(&activeAddr)
	if addr == 0 {
		return 0
	}
	t := tableAt(addr)
	i, ok := t.FetchAddUint64(offCount, 1)
	if !ok || i >= nrRecs {
		return 0
	}
	off := offRecs + uintptr(i)*recSize
	t.StoreUint64(off+offTs, 0)
	t.StoreUint32(off+offPid, uint32(bpf.GetCurrentPidTgid()>>32))
	t.StoreUint32(off+offCPU, bpf.GetSmpProcessorID())
	t.StoreReleaseUint64(off+offTs, bpf.KtimeGetBootNs())
	return 0
}

// recorded returns how many records count runs that took an index wrote:
// the runs past nrRecs found the table full.
func recorded(count uint64) uint64 {
	if count > nrRecs {
		return nrRecs
	}
	return count
}

// account adds the runs that took an index in a table between two reads
// of its count, before and after, to lost and full.
func account(before, after uint64) {
	l := recorded(after) - recorded(before)
	lost += l
	full += after - before - l
}

func sat32(v uint64) uint32 {
	if v > 0xffffffff {
		return 0xffffffff
	}
	return uint32(v)
}

// unpublish sets the ts of the first n records of t to 0.
func unpublish(t bpf.Arena, n uint64) {
	for i := uintptr(0); i < uintptr(n); i++ {
		t.StoreUint64(offRecs+i*recSize+offTs, 0)
	}
}

// flip points the hooks at the table the last drain emptied and returns
// the table they leave. A hook that read the old address before the
// switch still writes into the table it leaves, which the drain expects.
// The indices taken in the emptied table since then belong to hooks that
// read its address before the switch before, and their records are lost.
// Such a hook, delayed across two switches, still writes its record,
// which a drain has counted as lost. A later drain can then render it in
// place of the record of the run that took the same index since, or a
// record made of both, as with the C template.
//
// The serializer runs are not concurrent: shirudo runs one at a time, and
// two that interleaved would make both tables one.
func flip(active uint64) bpf.Arena {
	spare := tableAt(drainAddr)
	late, _ := spare.SwapUint64(offCount, 0)
	account(0, late)
	unpublish(spare, recorded(late))
	bpf.StoreReleaseUint64(&activeAddr, drainAddr)
	drainAddr = active
	return tableAt(active)
}

// render writes the header and then one record for each index taken in
// t into the chunk's payload, and returns the bytes it wrote. A record
// whose hook has not published it yet shows as zeros, and the header's
// number of records leaves it out. A drain counts it as lost, because it
// empties the table after render; a peek does not, because the next read
// finds it published.
//
// Each record goes to the place of its index. Were the places to depend
// on which records are published, the verifier of a release kernel would
// follow every combination and refuse the program as too large.
func render(t bpf.Arena, count uint64, ch *bpf.SerialChunk, drain bool) uint32 {
	n := recorded(count)
	data := unsafe.Pointer(&ch.Data)
	var unpublished uint64
	for i := uintptr(0); i < uintptr(n); i++ {
		off := offRecs + i*recSize
		var pid, cpu uint32
		ts, _ := t.LoadAcquireUint64(off + offTs)
		if ts == 0 {
			unpublished++
		} else {
			pid, _ = t.LoadUint32(off + offPid)
			cpu, _ = t.LoadUint32(off + offCPU)
		}
		dst := unsafe.Add(data, headerSize+i*recSize)
		*(*uint64)(dst) = ts
		*(*uint32)(unsafe.Add(dst, offPid)) = pid
		*(*uint32)(unsafe.Add(dst, offCPU)) = cpu
	}
	*(*uint32)(data) = uint32(n - unpublished)
	if !drain {
		unpublished = 0
	}
	*(*uint32)(unsafe.Add(data, 4)) = sat32(count - n + full)
	*(*uint32)(unsafe.Add(data, 8)) = sat32(lost + unpublished)
	*(*uint32)(unsafe.Add(data, 12)) = 0
	return uint32(headerSize + uintptr(n)*recSize)
}

// empty resets the count of t, which render read as count, and
// unpublishes its records. A hook that took an index between the two
// lost its record. One that takes an index after the swap writes into
// the emptied table, where the next flip finds it.
func empty(t bpf.Arena, count uint64) {
	taken, _ := t.SwapUint64(offCount, 0)
	unpublish(t, recorded(taken))
	lost, full = 0, 0
	account(count, taken)
}

//go:section syscall
//export shirudo_serialize__recs
func shirudoSerializeRecs(ctx unsafe.Pointer) int32 {
	c := (*bpf.SerializeCtx)(ctx)
	key := uint32(0)
	ch := (*bpf.SerialChunk)(bpf.MapLookupElem(unsafe.Pointer(&ser), unsafe.Pointer(&key)))
	if ch == nil {
		return -bpf.ENOENT
	}
	var n uint32
	var status int32
	// Without the tables there is no header to write: the read fails, as
	// it does in the C template.
	if active := bpf.LoadAcquireUint64(&activeAddr); active == 0 {
		status = -bpf.ENOMEM
	} else if c.Flags&bpf.SerialCtxFPeek != 0 {
		t := tableAt(active)
		count, _ := t.LoadUint64(offCount)
		n = render(t, count, ch, false)
	} else {
		t := flip(active)
		count, _ := t.LoadUint64(offCount)
		n = render(t, count, ch, true)
		empty(t, count)
	}
	ch.Magic = bpf.SerialMagic
	ch.Version = bpf.SerialVersion
	ch.Flags = bpf.SerialFDone
	ch.Status = status
	ch.ChunkIndex = 0
	ch.TotalChunks = 1
	ch.BytesTotal = n
	ch.BytesInChunk = n
	ch.PageIndex = c.PageIndex
	ch.Reserved = 0
	ch.Cursor = c.Cursor
	ch.NextCursor = c.Cursor
	ch.InvocationID = c.InvocationID
	return status
}

func main() {}

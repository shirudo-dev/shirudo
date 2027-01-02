// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package bpf

import "unsafe"

// ArenaMapExtra is a map_extra for an arena map: the address the arena
// starts at in a process that maps it. The kernel allocates no page of
// an arena that has neither this address nor a process that maps it,
// and no process maps a upatch's arena. It is below 4 GiB because a map
// field holds 32 bits, and leaves room for an arena of up to 3 GiB
// before the multiple of 4 GiB that the kernel refuses to let an arena
// cross.
const ArenaMapExtra = 1 << 30

// ArenaAllocPages allocates pages contiguous pages of the arena map m and
// returns the address of the first, or 0 when the arena has no room
// (bpf_arena_alloc_pages). Call it from the syscall program
// shirudo_test__<id>, which shirudo runs once at load. The library has
// no call that frees pages.
//
//export __shirudo_go_arena_alloc_pages
func ArenaAllocPages(m unsafe.Pointer, pages uint32) uintptr

// Arena is a range of arena memory: size bytes at address addr of the
// arena map m. Its methods take an offset into the range and refuse one
// that is out of range or misaligned, so a program can hold the address
// of a table in a global variable and reach its fields without a pointer
// Go can dereference.
//
// Every method makes the program refer to the map m. The verifier lets a
// program reach arena memory only when it does.
type Arena struct {
	m    unsafe.Pointer
	addr uintptr
	size uintptr
}

// NewArena returns the range of size bytes at address addr of the arena
// map m. With addr 0, what ArenaAllocPages returns when it fails, every
// method of the range reports false.
func NewArena(m unsafe.Pointer, addr, size uintptr) Arena {
	return Arena{m: m, addr: addr, size: size}
}

// at returns the address of the n bytes at off, or 0 when the range has
// no address, or the bytes are not all in the range or not aligned to n.
func (a Arena) at(off, n uintptr) uintptr {
	if a.addr == 0 || off >= a.size || a.size-off < n || (a.addr+off)&(n-1) != 0 {
		return 0
	}
	return a.addr + off
}

//export __shirudo_go_arena_load_u64
func arenaLoadUint64(m unsafe.Pointer, addr uintptr) uint64

//export __shirudo_go_arena_load_u32
func arenaLoadUint32(m unsafe.Pointer, addr uintptr) uint32

//export __shirudo_go_arena_store_u64
func arenaStoreUint64(m unsafe.Pointer, addr uintptr, v uint64)

//export __shirudo_go_arena_store_u32
func arenaStoreUint32(m unsafe.Pointer, addr uintptr, v uint32)

//export __shirudo_go_arena_load_acquire_u64
func arenaLoadAcquireUint64(m unsafe.Pointer, addr uintptr) uint64

//export __shirudo_go_arena_load_acquire_u32
func arenaLoadAcquireUint32(m unsafe.Pointer, addr uintptr) uint32

//export __shirudo_go_arena_store_release_u32
func arenaStoreReleaseUint32(m unsafe.Pointer, addr uintptr, v uint32)

//export __shirudo_go_arena_store_release_u64
func arenaStoreReleaseUint64(m unsafe.Pointer, addr uintptr, v uint64)

//export __shirudo_go_arena_swap_u64
func arenaSwapUint64(m unsafe.Pointer, addr uintptr, v uint64) uint64

//export __shirudo_go_arena_cmpxchg_u64
func arenaCompareAndSwapUint64(m unsafe.Pointer, addr uintptr, old, v uint64) uint64

//export __shirudo_go_arena_fetch_add_u64
func arenaFetchAddUint64(m unsafe.Pointer, addr uintptr, delta uint64) uint64

//export __shirudo_go_arena_fetch_add_u32
func arenaFetchAddUint32(m unsafe.Pointer, addr uintptr, delta uint32) uint32

// LoadUint64 reads the 64-bit value at off once, as READ_ONCE does, and
// reports whether off was in range and aligned.
func (a Arena) LoadUint64(off uintptr) (uint64, bool) {
	p := a.at(off, 8)
	if p == 0 {
		return 0, false
	}
	return arenaLoadUint64(a.m, p), true
}

// LoadUint32 reads the 32-bit value at off once and reports whether off
// was in range and aligned.
func (a Arena) LoadUint32(off uintptr) (uint32, bool) {
	p := a.at(off, 4)
	if p == 0 {
		return 0, false
	}
	return arenaLoadUint32(a.m, p), true
}

// StoreUint64 writes v at off once, as WRITE_ONCE does, and reports
// whether off was in range and aligned.
func (a Arena) StoreUint64(off uintptr, v uint64) bool {
	p := a.at(off, 8)
	if p == 0 {
		return false
	}
	arenaStoreUint64(a.m, p, v)
	return true
}

// StoreUint32 writes v at off once and reports whether off was in range
// and aligned.
func (a Arena) StoreUint32(off uintptr, v uint32) bool {
	p := a.at(off, 4)
	if p == 0 {
		return false
	}
	arenaStoreUint32(a.m, p, v)
	return true
}

// LoadAcquireUint64 reads the 64-bit value at off with acquire ordering,
// so that no later load or store of this program moves before it, and
// reports whether off was in range and aligned.
func (a Arena) LoadAcquireUint64(off uintptr) (uint64, bool) {
	p := a.at(off, 8)
	if p == 0 {
		return 0, false
	}
	return arenaLoadAcquireUint64(a.m, p), true
}

// StoreReleaseUint64 writes v at off with release ordering, so that a
// CPU that reads v with LoadAcquireUint64 sees every earlier store of
// this program, and reports whether off was in range and aligned.
func (a Arena) StoreReleaseUint64(off uintptr, v uint64) bool {
	p := a.at(off, 8)
	if p == 0 {
		return false
	}
	arenaStoreReleaseUint64(a.m, p, v)
	return true
}

// LoadAcquireUint32 is LoadAcquireUint64 for a 32-bit value.
func (a Arena) LoadAcquireUint32(off uintptr) (uint32, bool) {
	p := a.at(off, 4)
	if p == 0 {
		return 0, false
	}
	return arenaLoadAcquireUint32(a.m, p), true
}

// StoreReleaseUint32 is StoreReleaseUint64 for a 32-bit value.
func (a Arena) StoreReleaseUint32(off uintptr, v uint32) bool {
	p := a.at(off, 4)
	if p == 0 {
		return false
	}
	arenaStoreReleaseUint32(a.m, p, v)
	return true
}

// CompareAndSwapUint64 writes v at off if the value there is old, as the
// function CompareAndSwapUint32 does, returns the value before, and
// reports whether off was in range and aligned.
func (a Arena) CompareAndSwapUint64(off uintptr, old, v uint64) (uint64, bool) {
	p := a.at(off, 8)
	if p == 0 {
		return 0, false
	}
	return arenaCompareAndSwapUint64(a.m, p, old, v), true
}

// SwapUint64 writes v at off and returns the value before in one atomic
// instruction, which orders every load and store of this program before
// it before every one after it, and reports whether off was in range and
// aligned.
func (a Arena) SwapUint64(off uintptr, v uint64) (uint64, bool) {
	p := a.at(off, 8)
	if p == 0 {
		return 0, false
	}
	return arenaSwapUint64(a.m, p, v), true
}

// FetchAddUint64 adds delta to the 64-bit value at off in one atomic
// instruction, returns the value before, and reports whether off was in
// range and aligned.
func (a Arena) FetchAddUint64(off uintptr, delta uint64) (uint64, bool) {
	p := a.at(off, 8)
	if p == 0 {
		return 0, false
	}
	return arenaFetchAddUint64(a.m, p, delta), true
}

// FetchAddUint32 adds delta to the 32-bit value at off in one atomic
// instruction, returns the value before, and reports whether off was in
// range and aligned.
func (a Arena) FetchAddUint32(off uintptr, delta uint32) (uint32, bool) {
	p := a.at(off, 4)
	if p == 0 {
		return 0, false
	}
	return arenaFetchAddUint32(a.m, p, delta), true
}

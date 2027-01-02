// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package bpf

// Atomic operations on map values and global variables, each one BPF
// instruction. Use them instead of sync/atomic: its loads and stores are
// sequentially consistent, which LLVM cannot lower for BPF, and its Add
// returns the new value where the instruction returns the old one.

// FetchAddUint64 adds delta to *p in one atomic instruction and returns
// the value *p held before.
//
//export __shirudo_go_fetch_add_u64
func FetchAddUint64(p *uint64, delta uint64) uint64

// FetchAddUint32 adds delta to *p in one atomic instruction and returns
// the value *p held before.
//
//export __shirudo_go_fetch_add_u32
func FetchAddUint32(p *uint32, delta uint32) uint32

// LoadAcquireUint64 reads *p with acquire ordering: no later load or
// store of this program moves before it.
//
//export __shirudo_go_load_acquire_u64
func LoadAcquireUint64(p *uint64) uint64

// LoadAcquireUint32 reads *p with acquire ordering.
//
//export __shirudo_go_load_acquire_u32
func LoadAcquireUint32(p *uint32) uint32

// StoreReleaseUint64 writes v to *p with release ordering: every earlier
// load and store of this program is visible to a CPU that reads v with
// LoadAcquireUint64.
//
//export __shirudo_go_store_release_u64
func StoreReleaseUint64(p *uint64, v uint64)

// StoreReleaseUint32 writes v to *p with release ordering.
//
//export __shirudo_go_store_release_u32
func StoreReleaseUint32(p *uint32, v uint32)

// CompareAndSwapUint32 writes v to *p if *p holds old, in one atomic
// instruction, and returns the value *p held before: the swap happened
// if that is old. A swap that happened takes effect after every load and
// store the program does before it and before every one it does after.
// A swap that did not happen gives no ordering.
//
//export __shirudo_go_cmpxchg_u32
func CompareAndSwapUint32(p *uint32, old, v uint32) uint32

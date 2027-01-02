// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package bpf

import "unsafe"

// Map types, for the length of a map's type_ field (enum bpf_map_type).
const (
	MapTypeHash          = 1
	MapTypeArray         = 2
	MapTypePercpuHash    = 5
	MapTypePercpuArray   = 6
	MapTypeLRUHash       = 9
	MapTypeLRUPercpuHash = 10
	MapTypeArrayOfMaps   = 12
	MapTypeSkStorage     = 24
	MapTypeTaskStorage   = 29
	MapTypeArena         = 33
)

// Map creation flags, for the length of a map's map_flags field.
const (
	FNoPrealloc  = 1 << 0  // BPF_F_NO_PREALLOC
	FNoCommonLRU = 1 << 1  // BPF_F_NO_COMMON_LRU
	FRdonlyProg  = 1 << 7  // BPF_F_RDONLY_PROG
	FWronlyProg  = 1 << 8  // BPF_F_WRONLY_PROG
	FClone       = 1 << 9  // BPF_F_CLONE
	FMmapable    = 1 << 10 // BPF_F_MMAPABLE
)

// Update flags for MapUpdateElem.
const (
	Any     = 0 // BPF_ANY: create the element or replace it
	NoExist = 1 // BPF_NOEXIST: create the element only if it is missing
	Exist   = 2 // BPF_EXIST: replace the element only if it exists
)

// MapLookupElem returns a pointer to the value of the element of map m
// with the key at key, or nil (bpf_map_lookup_elem). m is the address of
// a map variable. The value is shared map memory that other runs write
// at the same time.
//
//export __shirudo_go_map_lookup_elem
func MapLookupElem(m, key unsafe.Pointer) unsafe.Pointer

// MapUpdateElem sets the element of map m with the key at key to the
// value at value, as flags allows, and returns 0 or a negative error
// (bpf_map_update_elem).
//
//export __shirudo_go_map_update_elem
func MapUpdateElem(m, key, value unsafe.Pointer, flags uint64) int64

// MapDeleteElem deletes the element of map m with the key at key and
// returns 0 or a negative error (bpf_map_delete_elem).
//
//export __shirudo_go_map_delete_elem
func MapDeleteElem(m, key unsafe.Pointer) int64

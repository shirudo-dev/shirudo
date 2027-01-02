// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package bpf

import "unsafe"

// The serializer ABI of bpf/lib/serializer.h. A serializer is a syscall
// program named shirudo_serialize__<map> that renders the records of
// <map> into the chunks of the shirudo_ser map, an array map with a
// uint32 key, SerialChunk values and 1 to SerialMaxChunks entries.
// shirudo upatch map runs it once per page with a SerializeCtx as its
// context.
const (
	SerialMagic        = 0x5a4c5253 // "SRLZ", little endian
	SerialVersion      = 1
	SerialMaxChunks    = 256
	SerialMaxPages     = 256
	SerialChunkPayload = 4032

	// SerialFDone in the Flags of chunk 0 marks the last page.
	SerialFDone = 1 << 0

	// SerialCtxFPeek in SerializeCtx.Flags asks for the records without
	// draining them.
	SerialCtxFPeek = 1 << 0
)

// SerializeCtx is struct serialize_ctx, the context of a serializer.
type SerializeCtx struct {
	Magic            uint32
	Version          uint32
	Flags            uint32
	MaxChunks        uint32
	ChunkPayloadSize uint32
	PageIndex        uint32
	Cursor           uint64
	InvocationID     uint64
}

// SerialChunk is struct serial_chunk, the value of the shirudo_ser map: a
// 64-byte header and SerialChunkPayload bytes of a page.
type SerialChunk struct {
	Magic        uint32
	Version      uint32
	Flags        uint32
	Status       int32
	ChunkIndex   uint32
	TotalChunks  uint32
	BytesTotal   uint32
	BytesInChunk uint32
	PageIndex    uint32
	Reserved     uint32
	Cursor       uint64
	NextCursor   uint64
	InvocationID uint64
	Data         [SerialChunkPayload]byte
}

// The sizes serializer.h checks; either line fails to compile when a
// size differs.
const (
	_ uintptr = 40 - unsafe.Sizeof(SerializeCtx{})
	_ uintptr = unsafe.Sizeof(SerializeCtx{}) - 40
	_ uintptr = 4096 - unsafe.Sizeof(SerialChunk{})
	_ uintptr = unsafe.Sizeof(SerialChunk{}) - 4096
)

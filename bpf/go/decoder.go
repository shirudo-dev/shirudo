// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package bpf

import "unsafe"

// The decoder ABI of bpf/lib/decoder.h. A manifest is a DecoderManifest
// variable in section .rodata. shirudo build finds it by its magic and
// signs the Lua source it names into the upatch.
const (
	DecoderManifestMagic = 0x44434544 // "DECD", little endian
	DecoderVersion       = 1
	DecoderLangLua       = 1
	DecoderInputMapV1    = 1
	DecoderExportLog     = 1
	DecoderExportMetric  = 2
)

// DecoderManifest is struct decoder_manifest. Its strings are NUL
// terminated. Upatch is the upatch's name or empty, and Source is
// relative to the program's source file.
type DecoderManifest struct {
	Magic        uint32
	Version      uint16
	Language     uint16
	APIVersion   uint16
	InputFormat  uint16
	ExportSignal uint16
	Reserved     uint16
	Upatch       [64]byte
	Map          [16]byte
	Source       [64]byte
	Entrypoint   [32]byte
}

// The size of struct decoder_manifest; either line fails to compile when
// it differs.
const (
	_ uintptr = 192 - unsafe.Sizeof(DecoderManifest{})
	_ uintptr = unsafe.Sizeof(DecoderManifest{}) - 192
)

// LuaDecoder returns the manifest of the Lua decoder in source, whose
// function decode exports map m of upatch as signal, DecoderExportLog or
// DecoderExportMetric. Call it only to initialize a package variable:
// TinyGo runs it at build time. TinyGo also drops a variable that no
// code reads, and the build gives no message for a missing decoder, so
// read the manifest in main, which the build drops:
//
//	func main() { volatile.LoadUint32(&decoder.Magic) }
func LuaDecoder(upatch, m, source string, signal uint16) DecoderManifest {
	d := DecoderManifest{
		Magic:        DecoderManifestMagic,
		Version:      DecoderVersion,
		Language:     DecoderLangLua,
		APIVersion:   1,
		InputFormat:  DecoderInputMapV1,
		ExportSignal: signal,
	}
	copy(d.Upatch[:len(d.Upatch)-1], upatch)
	copy(d.Map[:len(d.Map)-1], m)
	copy(d.Source[:len(d.Source)-1], source)
	copy(d.Entrypoint[:], "decode")
	return d
}

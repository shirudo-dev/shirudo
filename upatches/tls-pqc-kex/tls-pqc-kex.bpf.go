// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// tls-pqc-kex: nginx and Apache httpd on OpenSSL 3.5 refuse a TLS key
// exchange without ML-KEM, and kex counts the handshakes they answered by
// key exchange, passed or blocked. README.md says how it works and how to
// read the constants of another libssl build.
package main

import (
	"runtime/volatile"
	"unsafe"

	"github.com/shirudo-dev/shirudo/bpf/go"
)

// The x86-64 libssl.so.3 of Ubuntu's libssl3t64 3.5.5-1ubuntu3.8, build ID
// 4c487b8b84eb5ad27969aa0c9a49bf58b9730e84, gives the file offsets of
// ssl_security_default_callback() and ossl_statem_fatal() in the two
// uprobe sections below, the distance from the callback's entry to its
// ret, and offsetof(struct ssl_connection_st, server).
const (
	callbackRet         = 0x8b
	sslConnectionServer = 0x78
)

// openssl/ssl.h, openssl/sslerr.h and openssl/prov_ssl.h
const (
	secopVersion           = 9
	secopCurveSupported    = 0x20004
	secopCurveShared       = 0x20005
	reasonNoSuitableShare  = 101
	reasonUnsupportedProto = 258
	tls13Version           = 0x0304
)

// In a key of kex: a TLS group, or this for TLS 1.2 and older.
const kexOldTLS = 0x10000

// The policy bits of the Beefile, which decoders/kex.lua names. A task
// that executed a server's binary carries its bit, and so does every task
// it started.
const (
	policyApache  = 0x1
	policyNginx   = 0x4
	policyServers = policyApache | policyNginx
)

//go:section .rodata
//go:linkname kexDecoder kex_decoder
var kexDecoder = bpf.LuaDecoder("tls-pqc-kex", "kex", "decoders/kex.lua",
	bpf.DecoderExportMetric)

type kexKey struct {
	servers  uint64
	id       uint32
	reserved uint32
}

type kexCount struct {
	passed  uint64
	blocked uint64
}

type kexMap struct {
	type_       *[bpf.MapTypePercpuHash]int32
	max_entries *[128]int32
	key         *kexKey
	value       *kexCount
}

//go:section .maps
//go:linkname kex kex
var kex kexMap

// The answers OpenSSL got for the ClientHello a task is working on.
type handshake struct {
	ssl     uint64
	refused uint16
	passed  bool
	oldTLS  bool
}

type handshakeMap struct {
	type_     *[bpf.MapTypeTaskStorage]int32
	map_flags *[bpf.FNoPrealloc]int32
	key       *int32
	value     *handshake
}

//go:section .maps
//go:linkname handshakes handshakes
var handshakes handshakeMap

func taskHandshake(task unsafe.Pointer, flags uint64) *handshake {
	return (*handshake)(bpf.TaskStorageGet(unsafe.Pointer(&handshakes), task, flags))
}

func sslIsServer(ssl uint64) bool {
	var server int32
	bpf.ProbeReadUser(unsafe.Pointer(&server), 4, uintptr(ssl)+sslConnectionServer)
	return server != 0
}

func recorded(hs *handshake, ssl uint64) bool {
	return hs != nil && ssl != 0 && hs.ssl == ssl
}

func kexLookup(key *kexKey) *kexCount {
	m, k := unsafe.Pointer(&kex), unsafe.Pointer(key)
	if count := (*kexCount)(bpf.MapLookupElem(m, k)); count != nil {
		return count
	}
	var zero kexCount
	bpf.MapUpdateElem(m, k, unsafe.Pointer(&zero), bpf.NoExist)
	return (*kexCount)(bpf.MapLookupElem(m, k))
}

// A handshake is counted once, here under the first group that passed or
// in countBlocked under the first one refused.
func recordGroup(hs *handshake, key *kexKey, refused bool) {
	if refused {
		if hs.refused == 0 {
			hs.refused = uint16(key.id)
		}
		return
	}
	if hs.passed {
		return
	}
	hs.passed = true
	if count := kexLookup(key); count != nil {
		bpf.FetchAddUint64(&count.passed, 1)
	}
}

// The TLS groups IANA lists with ML-KEM, alone or beside a curve.
func groupHasMLKEM(group uint32) bool {
	switch group {
	case 0x0200, // MLKEM512
		0x0201, // MLKEM768
		0x0202, // MLKEM1024
		0x11eb, // SecP256r1MLKEM768
		0x11ec, // X25519MLKEM768
		0x11ed: // SecP384r1MLKEM1024
		return true
	}
	return false
}

// int ssl_security_default_callback(const SSL *s, const SSL_CTX *ctx,
//
//	int op, int bits, int nid, void *other, void *ex);
//
// OpenSSL calls it before it uses a protocol version or a group and drops
// what it answers 0 for. For a version, nid is the version. For a group,
// other points at its ID, two bytes on the caller's stack.
//
//go:section uprobe//usr/lib/x86_64-linux-gnu/libssl.so.3:0x35920
//export refuse_classical
func refuseClassical(ctx unsafe.Pointer) int32 {
	regs := (*bpf.PtRegsX86)(ctx)
	task := bpf.GetCurrentTaskBtf()
	op := uint32(regs.Dx)
	ssl := regs.Di

	if op != secopVersion && op != secopCurveSupported && op != secopCurveShared {
		return 0
	}
	key := kexKey{servers: bpf.ActivePolicy(task) & policyServers}
	if key.servers == 0 {
		return 0
	}
	hs := taskHandshake(task, bpf.StorageGetFCreate)

	var refuse bool
	if op == secopVersion {
		refuse = uint32(regs.R8) != tls13Version
		// A server settles the version of a ClientHello before it looks
		// at its groups, so a version starts the record. A connection the
		// task opened as a client gets none: it asks about its own groups,
		// not about a peer's.
		if hs != nil {
			hs.ssl = 0
			if sslIsServer(ssl) {
				hs.ssl = ssl
			}
			hs.refused = 0
			hs.passed = false
			hs.oldTLS = refuse
		}
	} else {
		// A read that fails leaves group 0, which is refused.
		var id [2]byte
		bpf.ProbeReadUser(unsafe.Pointer(&id), 2, uintptr(regs.R9))
		key.id = uint32(id[0])<<8 | uint32(id[1])
		refuse = !groupHasMLKEM(key.id)
		if recorded(hs, ssl) {
			recordGroup(hs, &key, refuse)
		}
	}
	if !refuse {
		return 0
	}

	// The stack is still the caller's: ret returns the 0 to it.
	regs.Ax = 0
	regs.Ip += callbackRet
	return 0
}

// void ossl_statem_fatal(SSL_CONNECTION *s, int al, int reason,
//
//	const char *fmt, ...);
//
// OpenSSL ends a handshake here. A ClientHello whose groups were all
// refused ends with no suitable key share, one for TLS 1.2 or older with
// an unsupported protocol.
//
//go:section uprobe//usr/lib/x86_64-linux-gnu/libssl.so.3:0xbabc0
//export count_blocked
func countBlocked(ctx unsafe.Pointer) int32 {
	regs := (*bpf.PtRegsX86)(ctx)
	task := bpf.GetCurrentTaskBtf()
	reason := uint32(regs.Dx)

	if reason != reasonNoSuitableShare && reason != reasonUnsupportedProto {
		return 0
	}
	hs := taskHandshake(task, 0)
	if hs == nil || !recorded(hs, regs.Di) {
		return 0
	}

	var key kexKey
	if reason == reasonUnsupportedProto && hs.oldTLS {
		key.id = kexOldTLS
	} else if reason == reasonNoSuitableShare && hs.refused != 0 && !hs.passed {
		key.id = uint32(hs.refused)
	} else {
		return 0
	}
	key.servers = bpf.ActivePolicy(task) & policyServers
	if count := kexLookup(&key); count != nil {
		bpf.FetchAddUint64(&count.blocked, 1)
	}
	return 0
}

// The build reads the manifest from the object, no program does, and this
// keeps it there.
func main() { volatile.LoadUint32(&kexDecoder.Magic) }

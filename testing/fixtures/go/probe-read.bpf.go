// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Copies what the kernel's hooks point to: the file name and the open
// flags of each process's last open, from user and kernel memory, the
// first bytes of the path of its last readlink, and the device name of
// the last mount.
//
// Each program reads its user memory once: another thread can change the
// bytes between two reads, and the two copies would then disagree.
package main

import (
	"unsafe"

	"github.com/shirudo-dev/shirudo/bpf/go"
)

const nameLen = 128

// struct open_how of include/uapi/linux/openat2.h.
type openHow struct {
	flags   uint64
	mode    uint64
	resolve uint64
}

type openRec struct {
	ns     uint64
	how    openHow
	length int64
	name   [nameLen]byte
}

type openMap struct {
	type_       *[bpf.MapTypeLRUHash]int32
	max_entries *[1024]int32
	key         *uint32
	value       *openRec
}

//go:section .maps
//go:linkname opens last_open
var opens openMap

type linkMap struct {
	type_       *[bpf.MapTypeLRUHash]int32
	max_entries *[1024]int32
	key         *uint32
	value       *uint64
}

//go:section .maps
//go:linkname links last_readlink
var links linkMap

// A hash map, whose update puts a whole value in place of the old one.
// An array's update copies into the element, so two mounts at once could
// leave a name made of both.
type mountMap struct {
	type_       *[bpf.MapTypeHash]int32
	max_entries *[1]int32
	key         *uint32
	value       *[64]byte
}

//go:section .maps
//go:linkname mounts last_mount
var mounts mountMap

// int do_sys_openat2(int dfd, const char __user *filename,
// struct open_how *how)
//
// A kernel whose compiler inlined the function into open() and openat()
// runs the program for openat2() alone.
//
//go:section fentry/do_sys_openat2
//export see_open
func seeOpen(ctx unsafe.Pointer) int32 {
	var r openRec
	filename := uintptr(bpf.Arg(ctx, 1))
	r.ns = bpf.KtimeGetNs()
	bpf.ProbeReadKernel(unsafe.Pointer(&r.how), uint32(unsafe.Sizeof(r.how)), bpf.ArgPointer(ctx, 2))
	r.length = bpf.ProbeReadUserStr(unsafe.Pointer(&r.name), nameLen, filename)
	tgid := uint32(bpf.GetCurrentPidTgid() >> 32)
	bpf.MapUpdateElem(unsafe.Pointer(&opens), unsafe.Pointer(&tgid), unsafe.Pointer(&r), bpf.Any)
	return 0
}

// int do_readlinkat(int dfd, const char __user *pathname,
// char __user *buf, int bufsiz)
//
// The 8 bytes at the path's address: after a shorter path, the bytes that
// follow its NUL in the caller's memory. A kernel whose compiler inlined
// the function into readlink() runs the program for readlinkat() alone.
//
//go:section fentry/do_readlinkat
//export see_readlink
func seeReadlink(ctx unsafe.Pointer) int32 {
	var prefix uint64
	if bpf.ProbeReadUser(unsafe.Pointer(&prefix), 8, uintptr(bpf.Arg(ctx, 1))) != 0 {
		return 0
	}
	tgid := uint32(bpf.GetCurrentPidTgid() >> 32)
	bpf.MapUpdateElem(unsafe.Pointer(&links), unsafe.Pointer(&tgid), unsafe.Pointer(&prefix), bpf.Any)
	return 0
}

// int sb_mount(const char *dev_name, const struct path *path,
// const char *type, unsigned long flags, void *data)
//
//go:section lsm/sb_mount
//export see_mount
func seeMount(ctx unsafe.Pointer) int32 {
	var dev [64]byte
	key := uint32(0)
	if bpf.ProbeReadKernelStr(unsafe.Pointer(&dev), uint32(len(dev)), bpf.ArgPointer(ctx, 0)) > 0 {
		bpf.MapUpdateElem(unsafe.Pointer(&mounts), unsafe.Pointer(&key), unsafe.Pointer(&dev), bpf.Any)
	}
	return int32(bpf.Arg(ctx, 5))
}

func main() {}

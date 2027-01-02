// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package bpf

import "unsafe"

// StorageGetFCreate makes TaskStorageGet and SkStorageGet create the
// element when the task or socket has none
// (BPF_LOCAL_STORAGE_GET_F_CREATE).
const StorageGetFCreate = 1

// GetCurrentTaskBtf returns the current task's struct task_struct, which
// core_load accessors, TaskStorageGet and kernel functions take
// (bpf_get_current_task_btf).
//
//export __shirudo_go_get_current_task_btf
func GetCurrentTaskBtf() unsafe.Pointer

// TaskStorageGet returns a pointer to the value of task in the task
// storage map m, or nil. With StorageGetFCreate it creates a missing
// value, zeroed (bpf_task_storage_get).
//
//export __shirudo_go_task_storage_get
func TaskStorageGet(m, task unsafe.Pointer, flags uint64) unsafe.Pointer

// TaskStorageDelete deletes the value of task in the task storage map m
// and returns 0 or a negative error (bpf_task_storage_delete).
//
//export __shirudo_go_task_storage_delete
func TaskStorageDelete(m, task unsafe.Pointer) int64

// SkStorageGet returns a pointer to the value of the struct sock sk in
// the socket storage map m, or nil, as TaskStorageGet does for a task
// (bpf_sk_storage_get).
//
//export __shirudo_go_sk_storage_get
func SkStorageGet(m, sk unsafe.Pointer, flags uint64) unsafe.Pointer

// RcuReadLock starts an RCU read-side section, which RcuReadUnlock ends.
// A sleepable program needs one to follow a pointer that RCU protects.
//
//export __shirudo_go_rcu_read_lock
func RcuReadLock()

// RcuReadUnlock ends the section RcuReadLock started.
//
//export __shirudo_go_rcu_read_unlock
func RcuReadUnlock()

//export __shirudo_go_get_file_xattr
func getFileXattr(file unsafe.Pointer, name *byte, buf unsafe.Pointer, size uint32) int32

// GetFileXattr reads the extended attribute name of the struct file file
// into the size bytes at buf and returns its length or a negative error
// (bpf_get_file_xattr). It sleeps, so only a sleepable program, such as
// one of lsm.s, can call it. name is a constant that ends in a NUL, and
// buf points into a map value, never to the stack.
func GetFileXattr(file unsafe.Pointer, name string, buf unsafe.Pointer, size uint32) int32 {
	return getFileXattr(file, unsafe.StringData(name), buf, size)
}

// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package bpf

import "unsafe"

// The iterators are the kernel's open-coded ones, which the verifier
// follows: declare one as a local variable, start it with New, call Next
// until it reports the end, and call Destroy on every path after New,
// a break included. The verifier checks a loop over one without walking
// every round, so its bound can be larger than that of a plain loop.

// IterNum counts from start to end - 1 (struct bpf_iter_num).
type IterNum struct {
	_ [1]uint64
}

//export __shirudo_go_iter_num_new
func iterNumNew(it unsafe.Pointer, start, end int32) int32

//export __shirudo_go_iter_num_next
func iterNumNext(it unsafe.Pointer) *int32

//export __shirudo_go_iter_num_destroy
func iterNumDestroy(it unsafe.Pointer)

// New starts the iterator and returns 0 or a negative error.
func (it *IterNum) New(start, end int32) int32 {
	return iterNumNew(unsafe.Pointer(it), start, end)
}

// Next returns the next number, or false at the end.
func (it *IterNum) Next() (int32, bool) {
	p := iterNumNext(unsafe.Pointer(it))
	if p == nil {
		return 0, false
	}
	return *p, true
}

// Destroy ends the iterator.
func (it *IterNum) Destroy() {
	iterNumDestroy(unsafe.Pointer(it))
}

// IterTaskAllProcs makes an IterTask return the thread group leader of
// every process (BPF_TASK_ITER_ALL_PROCS).
const IterTaskAllProcs = 0

// IterTask walks tasks (struct bpf_iter_task). It needs RcuReadLock held
// from New to Destroy.
type IterTask struct {
	_ [3]uint64
}

//export __shirudo_go_iter_task_new
func iterTaskNew(it, task unsafe.Pointer, flags uint32) int32

//export __shirudo_go_iter_task_next
func iterTaskNext(it unsafe.Pointer) unsafe.Pointer

//export __shirudo_go_iter_task_destroy
func iterTaskDestroy(it unsafe.Pointer)

// New starts the iterator and returns 0 or a negative error. task is nil
// with IterTaskAllProcs.
func (it *IterTask) New(task unsafe.Pointer, flags uint32) int32 {
	return iterTaskNew(unsafe.Pointer(it), task, flags)
}

// Next returns the next struct task_struct, or nil at the end.
func (it *IterTask) Next() unsafe.Pointer {
	return iterTaskNext(unsafe.Pointer(it))
}

// Destroy ends the iterator.
func (it *IterTask) Destroy() {
	iterTaskDestroy(unsafe.Pointer(it))
}

// IterTaskVMA walks the memory mappings of a task (struct
// bpf_iter_task_vma).
type IterTaskVMA struct {
	_ [1]uint64
}

//export __shirudo_go_iter_task_vma_new
func iterTaskVMANew(it, task unsafe.Pointer, addr uint64) int32

//export __shirudo_go_iter_task_vma_next
func iterTaskVMANext(it unsafe.Pointer) unsafe.Pointer

//export __shirudo_go_iter_task_vma_destroy
func iterTaskVMADestroy(it unsafe.Pointer)

// New starts the iterator at the mapping of task that holds addr or
// follows it, and returns 0 or a negative error: EBUSY when the kernel
// cannot take the lock of the task's memory map.
func (it *IterTaskVMA) New(task unsafe.Pointer, addr uint64) int32 {
	return iterTaskVMANew(unsafe.Pointer(it), task, addr)
}

// Next returns the next struct vm_area_struct, or nil at the end.
func (it *IterTaskVMA) Next() unsafe.Pointer {
	return iterTaskVMANext(unsafe.Pointer(it))
}

// Destroy ends the iterator.
func (it *IterTaskVMA) Destroy() {
	iterTaskVMADestroy(unsafe.Pointer(it))
}

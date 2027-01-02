// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package bpf

import "unsafe"

// TaskCommLen is the size of a task's command name, NUL included.
const TaskCommLen = 16

// KtimeGetNs returns the time since boot in nanoseconds, without the time
// the system was suspended (bpf_ktime_get_ns).
//
//export __shirudo_go_ktime_get_ns
func KtimeGetNs() uint64

// KtimeGetBootNs returns the time since boot in nanoseconds, with the time
// the system was suspended (bpf_ktime_get_boot_ns).
//
//export __shirudo_go_ktime_get_boot_ns
func KtimeGetBootNs() uint64

// GetCurrentPidTgid returns the current task's thread group ID, the PID
// userspace sees, in the upper 32 bits and its thread ID in the lower 32
// bits (bpf_get_current_pid_tgid).
//
//export __shirudo_go_get_current_pid_tgid
func GetCurrentPidTgid() uint64

// GetCurrentUidGid returns the current task's group ID in the upper 32
// bits and its user ID in the lower 32 bits (bpf_get_current_uid_gid).
//
//export __shirudo_go_get_current_uid_gid
func GetCurrentUidGid() uint64

// GetSmpProcessorID returns the ID of the CPU the program runs on
// (bpf_get_smp_processor_id).
//
//export __shirudo_go_get_smp_processor_id
func GetSmpProcessorID() uint32

//export __shirudo_go_get_current_comm
func getCurrentComm(buf unsafe.Pointer, size uint32) int64

// GetCurrentComm copies the current task's command name into comm, NUL
// terminated, and returns 0, or a negative error with comm zeroed
// (bpf_get_current_comm).
func GetCurrentComm(comm *[TaskCommLen]byte) int64 {
	return getCurrentComm(unsafe.Pointer(comm), TaskCommLen)
}

// ProbeReadKernel copies size bytes from the kernel address src to dst
// and returns 0, or a negative error with dst zeroed
// (bpf_probe_read_kernel).
//
//export __shirudo_go_probe_read_kernel
func ProbeReadKernel(dst unsafe.Pointer, size uint32, src unsafe.Pointer) int64

// ProbeReadKernelStr copies the NUL-terminated string at the kernel
// address src to dst, at most size bytes with the NUL, and returns the
// bytes copied with the NUL, or a negative error
// (bpf_probe_read_kernel_str).
//
//export __shirudo_go_probe_read_kernel_str
func ProbeReadKernelStr(dst unsafe.Pointer, size uint32, src unsafe.Pointer) int64

// ProbeReadUser copies size bytes from the address src in the current
// task's memory to dst and returns 0, or a negative error with dst zeroed
// (bpf_probe_read_user). A user address is a uintptr, never dereferenced
// in the program.
//
//export __shirudo_go_probe_read_user
func ProbeReadUser(dst unsafe.Pointer, size uint32, src uintptr) int64

// ProbeReadUserStr copies the NUL-terminated string at the address src
// in the current task's memory to dst, at most size bytes with the NUL,
// and returns the bytes copied with the NUL, or a negative error
// (bpf_probe_read_user_str).
//
//export __shirudo_go_probe_read_user_str
func ProbeReadUserStr(dst unsafe.Pointer, size uint32, src uintptr) int64

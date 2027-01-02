// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package bpf

// Kernel error numbers, positive, from include/uapi/asm-generic/errno-base.h
// and errno.h, the same on every architecture shirudo supports. Helpers
// return an error negated, and an lsm or fmod_ret program refuses with
// one negated: return -bpf.EPERM.
const (
	EPERM        = 1   // operation not permitted
	ENOENT       = 2   // no such file or directory
	ESRCH        = 3   // no such process
	EINTR        = 4   // interrupted system call
	EIO          = 5   // I/O error
	ENXIO        = 6   // no such device or address
	E2BIG        = 7   // argument list too long
	EBADF        = 9   // bad file number
	EAGAIN       = 11  // try again
	ENOMEM       = 12  // out of memory
	EACCES       = 13  // permission denied
	EFAULT       = 14  // bad address
	EBUSY        = 16  // device or resource busy
	EEXIST       = 17  // file exists
	ENODEV       = 19  // no such device
	ENOTDIR      = 20  // not a directory
	EISDIR       = 21  // is a directory
	EINVAL       = 22  // invalid argument
	ENOSPC       = 28  // no space left on device
	EROFS        = 30  // read-only file system
	ERANGE       = 34  // result out of range
	ENOSYS       = 38  // function not implemented
	ENODATA      = 61  // no data available
	EOVERFLOW    = 75  // value too large for defined data type
	EOPNOTSUPP   = 95  // operation not supported
	ECONNREFUSED = 111 // connection refused
)

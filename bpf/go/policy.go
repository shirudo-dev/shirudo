// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package bpf

import "unsafe"

// The extended attributes of bpf/lib/xattr.h, NUL terminated for
// GetFileXattr. A seal label is LabelLen bytes.
const (
	XattrSeal   = "security.bpf.shirudo\x00"
	XattrPolicy = "security.bpf.shirudo.policy\x00"
	LabelLen    = 64
)

// TaskPolicy is struct task_policy of bpf/lib/policy.h.
type TaskPolicy struct {
	Active    uint64
	Candidate uint64
}

type taskPolicyMap struct {
	type_     *[MapTypeTaskStorage]int32
	map_flags *[FNoPrealloc]int32
	key       *int32
	value     *TaskPolicy
}

// taskPolicy is the map in which shirudo keeps the policy bits of each
// task, which policy-label upatches share by its name.
//
//go:section .maps
//go:linkname taskPolicy shirudo_task_policy
var taskPolicy taskPolicyMap

type sockPolicyMap struct {
	type_     *[MapTypeSkStorage]int32
	map_flags *[FNoPrealloc | FClone]int32
	key       *int32
	value     *uint64
}

// sockPolicy is the map in which shirudo keeps the policy bits a socket
// was created with. A package with policy labels must declare both maps.
//
//go:section .maps
//go:linkname sockPolicy shirudo_sock_policy
var sockPolicy sockPolicyMap

// keep makes the calling program reference p, a map that no program
// uses, which TinyGo would drop.
//
//export __shirudo_go_keep
func keep(p unsafe.Pointer)

// ActivePolicy returns the policy bits of task, a struct task_struct: one
// bit per [[upatches.policy]] entry of the Beefile whose binary the task
// executed or descends from, and 0 for a task outside every policy.
func ActivePolicy(task unsafe.Pointer) uint64 {
	keep(unsafe.Pointer(&sockPolicy))
	policy := (*TaskPolicy)(TaskStorageGet(unsafe.Pointer(&taskPolicy), task, 0))
	if policy == nil {
		return 0
	}
	return policy.Active
}

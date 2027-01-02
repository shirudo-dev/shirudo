// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// app-sandbox: a task that carries a sandbox's policy bit executes only
// the files its sandbox names, connects only to the networks it names,
// and does not create, rename or open for writing a file whose name
// matches a pattern it denies. The rules are those of the config upatches
// in the slots of sandbox_slots, app-sandbox-policy in slot 0 and one per
// application in the others; each restricts the sandboxes it names, and
// a sandbox no config names is restricted in nothing. The config upatches
// stay C: they hold data and no program.
package main

import (
	"unsafe"

	"github.com/shirudo-dev/shirudo/bpf/go"
)

const (
	afUnspec     = 0
	afInet       = 2
	afInet6      = 10
	afPacket     = 17
	sockRaw      = 3
	sockTypeMask = 0xf
	fmodeWrite   = 0x2
	attrSize     = 0x8
	nameMax      = 255
)

// The limits and operations of sandbox.h.
const (
	sandboxMax = 32
	netMax     = 128
	fimMax     = 64
	globMax    = 32

	fimCreate = 0x1
	fimRename = 0x2
	fimWrite  = 0x4
)

// The structs of sandbox.h, which gen_policy.py packs byte for byte.
type execRule struct {
	sandbox uint64
	allowed uint64
}

type netRule struct {
	sandboxes uint64
	addr      [2]uint64
	mask      [2]uint64
}

type fimRule struct {
	sandboxes uint64
	ops       uint8
	prefixLen uint8
	suffixLen uint8
	wildcard  uint8
	reserved  [4]uint8
	prefix    [globMax]uint8
	suffix    [globMax]uint8
}

type sandboxPolicy struct {
	sandboxes    uint64
	execEnforced uint64
	netEnforced  uint64
	nrExec       uint32
	nrNet        uint32
	nrFim        uint32
	reserved     uint32
	exec         [sandboxMax]execRule
	net          [netMax]netRule
	fim          [fimMax]fimRule
}

// A struct whose size or last array is not where sandbox.h puts it
// fails the build: an unsigned constant cannot be negative.
const (
	_ = unsafe.Sizeof(execRule{}) - 16
	_ = 16 - unsafe.Sizeof(execRule{})
	_ = unsafe.Sizeof(netRule{}) - 40
	_ = 40 - unsafe.Sizeof(netRule{})
	_ = unsafe.Sizeof(fimRule{}) - 80
	_ = 80 - unsafe.Sizeof(fimRule{})
	_ = unsafe.Offsetof(sandboxPolicy{}.exec) - 40
	_ = 40 - unsafe.Offsetof(sandboxPolicy{}.exec)
	_ = unsafe.Offsetof(sandboxPolicy{}.fim) - 5672
	_ = 5672 - unsafe.Offsetof(sandboxPolicy{}.fim)
	_ = unsafe.Sizeof(sandboxPolicy{}) - 10792
	_ = 10792 - unsafe.Sizeof(sandboxPolicy{})
)

// Slot 0 takes app-sandbox-policy, the others a config each. Slot k holds
// the rules of policy bits 8k to 8k + 7, so a hook looks up only the
// slots of the task's bits, and a config cannot restrict a sandbox of
// another slot.
const (
	sandboxSlotCount = 8
	sandboxSlotBits  = 8
)

// What libbpf makes of the .rodata of app-sandbox-policy.
type sandboxRules struct {
	type_       *[bpf.MapTypeArray]int32
	max_entries *[1]int32
	key         *uint32
	value       *sandboxPolicy
	map_flags   *[bpf.FRdonlyProg | bpf.FMmapable]int32
}

type sandboxSlotsMap struct {
	type_       *[bpf.MapTypeArrayOfMaps]int32
	max_entries *[sandboxSlotCount]int32
	key         *uint32
	values      [0]*sandboxRules
}

//go:section .maps
//go:linkname sandboxSlots sandbox_slots
var sandboxSlots sandboxSlotsMap

type label struct {
	bits uint64
}

type sandboxLabelMap struct {
	type_     *[bpf.MapTypeTaskStorage]int32
	map_flags *[bpf.FNoPrealloc]int32
	key       *int32
	value     *label
}

// bpf_dynptr_from_mem() takes map memory only, and the exec hook sleeps.
//
//go:section .maps
//go:linkname sandboxLabel sandbox_label
var sandboxLabel sandboxLabelMap

// sockaddrIn and sockaddrIn6 are struct sockaddr_in and sockaddr_in6,
// whose layout is part of the kernel's ABI.
type sockaddrIn struct {
	family uint16
	port   uint16
	addr   [4]uint8
	zero   [8]uint8
}

type sockaddrIn6 struct {
	family   uint16
	port     uint16
	flowinfo uint32
	addr     [4]uint32
	scopeID  uint32
}

const (
	_ = unsafe.Sizeof(sockaddrIn{}) - 16
	_ = 16 - unsafe.Sizeof(sockaddrIn{})
	_ = unsafe.Sizeof(sockaddrIn6{}) - 28
	_ = 28 - unsafe.Sizeof(sockaddrIn6{})
)

// The first and the last bytes of a file name, all a pattern compares.
type sandboxName struct {
	len     uint32
	tailLen uint32
	head    [globMax]uint8
	tail    [globMax]uint8
}

//export core_load.linux_binprm.file
func bprmFile(bprm unsafe.Pointer) unsafe.Pointer

//export core_load.msghdr.msg_name
func msgName(msg unsafe.Pointer) unsafe.Pointer

//export core_load.msghdr.msg_namelen
func msgNamelen(msg unsafe.Pointer) int32

//export core_load.socket.sk
func socketSk(sock unsafe.Pointer) unsafe.Pointer

//export core_load.sock.__sk_common.skc_family
func sockFamily(sk unsafe.Pointer) uint16

//export core_load.dentry.d_name.name
func dentryName(dentry unsafe.Pointer) unsafe.Pointer

//export core_load.dentry.d_name.len
func dentryNameLen(dentry unsafe.Pointer) uint32

//export core_load.file.f_mode
func fileMode(file unsafe.Pointer) uint32

//export core_load.file.f_path.dentry
func fileDentry(file unsafe.Pointer) unsafe.Pointer

//export core_load.iattr.ia_valid
func iattrValid(attr unsafe.Pointer) uint32

// currentSandboxes returns the policy bits of the current task. A task
// outside every policy pays only this lookup and none of the slots.
func currentSandboxes() uint64 {
	return bpf.ActivePolicy(bpf.GetCurrentTaskBtf())
}

// slotRules returns the rules in a slot and which of the task's sandboxes
// they name, or nil for a slot that holds none of the task's bits or that
// no config filled. A slot a config left holds the empty map, whose
// zeroed rules name no sandbox.
func slotRules(slot uint32, active uint64) (*sandboxPolicy, uint64) {
	active &= (1<<sandboxSlotBits - 1) << ((slot * sandboxSlotBits) & 63)
	if active == 0 {
		return nil, 0
	}
	inner := bpf.MapLookupElem(unsafe.Pointer(&sandboxSlots), unsafe.Pointer(&slot))
	if inner == nil {
		return nil, 0
	}
	zero := uint32(0)
	rules := (*sandboxPolicy)(bpf.MapLookupElem(inner, unsafe.Pointer(&zero)))
	if rules == nil {
		return nil, 0
	}
	return rules, active & rules.sandboxes
}

// filePolicyBits returns the policy bits file is labeled with, 0 for a
// file without the label, and false when it cannot tell.
func filePolicyBits(file unsafe.Pointer) (uint64, bool) {
	l := (*label)(bpf.TaskStorageGet(unsafe.Pointer(&sandboxLabel),
		bpf.GetCurrentTaskBtf(), bpf.StorageGetFCreate))
	if l == nil {
		return 0, false
	}
	size := uint32(unsafe.Sizeof(l.bits))
	n := bpf.GetFileXattr(file, bpf.XattrPolicy, unsafe.Pointer(&l.bits), size)
	if n == -bpf.ENODATA || n == -bpf.EOPNOTSUPP {
		return 0, true
	}
	if n != int32(size) {
		return 0, false
	}
	return l.bits, true
}

func execAllowed(rules *sandboxPolicy, sandboxes, fileBits uint64) bool {
	nrExec := rules.nrExec
	for i := uint32(0); i < sandboxMax; i++ {
		if i >= nrExec {
			break
		}
		rule := &rules.exec[i]
		if sandboxes&rule.sandbox != 0 && fileBits&rule.allowed == 0 {
			return false
		}
	}
	return true
}

// The kernel calls it for a script and again for each interpreter.
//
//go:section lsm.s/bprm_check_security
//export sandbox_exec
func sandboxExec(ctx unsafe.Pointer) int32 {
	if ret := int32(bpf.Arg(ctx, 1)); ret != 0 {
		return ret
	}
	active := currentSandboxes()
	if active == 0 {
		return 0
	}
	bprm := bpf.ArgPointer(ctx, 0)
	verdict := int32(0)
	fileBits := uint64(0)
	labelsRead := false
	var it bpf.IterNum
	it.New(0, sandboxSlotCount)
	for {
		slot, ok := it.Next()
		if !ok {
			break
		}
		rules, sandboxes := slotRules(uint32(slot), active)
		if rules == nil {
			continue
		}
		sandboxes &= rules.execEnforced
		if sandboxes == 0 {
			continue
		}
		if !labelsRead {
			file := bprmFile(bprm)
			if file == nil {
				verdict = -bpf.EACCES
				break
			}
			fileBits, labelsRead = filePolicyBits(file)
			if !labelsRead {
				verdict = -bpf.EACCES
				break
			}
		}
		if !execAllowed(rules, sandboxes, fileBits) {
			verdict = -bpf.EACCES
			break
		}
	}
	it.Destroy()
	return verdict
}

func netAllowed(rules *sandboxPolicy, sandboxes uint64, addr *[2]uint64) bool {
	nrNet := rules.nrNet
	allowed := uint64(0)
	for i := uint32(0); i < netMax; i++ {
		if i >= nrNet {
			break
		}
		rule := &rules.net[i]
		if addr[0]&rule.mask[0] == rule.addr[0] &&
			addr[1]&rule.mask[1] == rule.addr[1] {
			allowed |= rule.sandboxes
		}
	}
	return sandboxes&^allowed == 0
}

func peerVerdict(rules *sandboxPolicy, sandboxes uint64, family uint16,
	address unsafe.Pointer, addrlen int32) int32 {
	// In network byte order, IPv4 as ::ffff:a.b.c.d.
	var addr [2]uint64

	switch family {
	case afInet:
		var sin sockaddrIn
		if addrlen < int32(unsafe.Sizeof(sin)) ||
			bpf.ProbeReadKernel(unsafe.Pointer(&sin), uint32(unsafe.Sizeof(sin)), address) != 0 {
			return -bpf.EACCES
		}
		bytes := (*[16]uint8)(unsafe.Pointer(&addr))
		bytes[10] = 0xff
		bytes[11] = 0xff
		*(*[4]uint8)(unsafe.Pointer(&bytes[12])) = sin.addr
	case afInet6:
		var sin6 sockaddrIn6
		if addrlen < int32(unsafe.Sizeof(sin6)) ||
			bpf.ProbeReadKernel(unsafe.Pointer(&sin6), uint32(unsafe.Sizeof(sin6)), address) != 0 {
			return -bpf.EACCES
		}
		*(*[4]uint32)(unsafe.Pointer(&addr)) = sin6.addr
	default:
		return 0
	}
	if netAllowed(rules, sandboxes, &addr) {
		return 0
	}
	return -bpf.EACCES
}

// peerVerdicts returns the verdict of every slot that enforces networks
// for the task.
func peerVerdicts(active uint64, family uint16, address unsafe.Pointer, addrlen int32) int32 {
	verdict := int32(0)
	var it bpf.IterNum
	it.New(0, sandboxSlotCount)
	for {
		slot, ok := it.Next()
		if !ok {
			break
		}
		rules, sandboxes := slotRules(uint32(slot), active)
		if rules == nil {
			continue
		}
		sandboxes &= rules.netEnforced
		if sandboxes == 0 {
			continue
		}
		verdict = peerVerdict(rules, sandboxes, family, address, addrlen)
		if verdict != 0 {
			break
		}
	}
	it.Destroy()
	return verdict
}

// netEnforced reports whether a slot enforces networks for one of the
// task's sandboxes.
func netEnforced(active uint64) bool {
	enforced := false
	var it bpf.IterNum
	it.New(0, sandboxSlotCount)
	for {
		slot, ok := it.Next()
		if !ok {
			break
		}
		rules, sandboxes := slotRules(uint32(slot), active)
		if rules != nil && sandboxes&rules.netEnforced != 0 {
			enforced = true
			break
		}
	}
	it.Destroy()
	return enforced
}

// addressFamily reads the family of a struct sockaddr, its first member.
func addressFamily(address unsafe.Pointer, addrlen int32) (uint16, bool) {
	var family uint16
	size := uint32(unsafe.Sizeof(family))
	if addrlen < int32(size) ||
		bpf.ProbeReadKernel(unsafe.Pointer(&family), size, address) != 0 {
		return 0, false
	}
	return family, true
}

//go:section lsm/socket_connect
//export sandbox_connect
func sandboxConnect(ctx unsafe.Pointer) int32 {
	if ret := int32(bpf.Arg(ctx, 3)); ret != 0 {
		return ret
	}
	active := currentSandboxes()
	if active == 0 || !netEnforced(active) {
		return 0
	}
	address := bpf.ArgPointer(ctx, 1)
	addrlen := int32(bpf.Arg(ctx, 2))
	if address == nil {
		return -bpf.EACCES
	}
	family, ok := addressFamily(address, addrlen)
	if !ok {
		return -bpf.EACCES
	}
	return peerVerdicts(active, family, address, addrlen)
}

//go:section lsm/socket_sendmsg
//export sandbox_sendmsg
func sandboxSendmsg(ctx unsafe.Pointer) int32 {
	if ret := int32(bpf.Arg(ctx, 3)); ret != 0 {
		return ret
	}
	msg := bpf.ArgPointer(ctx, 1)
	address := msgName(msg)
	if address == nil {
		return 0
	}
	active := currentSandboxes()
	if active == 0 || !netEnforced(active) {
		return 0
	}
	addrlen := msgNamelen(msg)
	family, ok := addressFamily(address, addrlen)
	if !ok {
		return -bpf.EACCES
	}
	// IPv4 sends to an AF_UNSPEC address as to an AF_INET one.
	if family == afUnspec {
		sk := socketSk(bpf.ArgPointer(ctx, 0))
		if sk != nil && sockFamily(sk) == afInet {
			family = afInet
		}
	}
	return peerVerdicts(active, family, address, addrlen)
}

// A raw or packet socket writes its own headers, past both hooks above.
//
//go:section lsm/socket_create
//export sandbox_socket_create
func sandboxSocketCreate(ctx unsafe.Pointer) int32 {
	ret := int32(bpf.Arg(ctx, 4))
	if ret != 0 || int32(bpf.Arg(ctx, 3)) != 0 {
		return ret
	}
	family := int32(bpf.Arg(ctx, 0))
	sockType := int32(bpf.Arg(ctx, 1))
	if family != afPacket &&
		!((family == afInet || family == afInet6) &&
			sockType&sockTypeMask == sockRaw) {
		return 0
	}
	active := currentSandboxes()
	if active != 0 && netEnforced(active) {
		return -bpf.EACCES
	}
	return 0
}

func readName(dentry unsafe.Pointer, name *sandboxName) bool {
	bytes := dentryName(dentry)
	n := dentryNameLen(dentry)
	if n == 0 || n > nameMax {
		return false
	}
	part := n
	if part > globMax {
		part = globMax
	}
	if bpf.ProbeReadKernel(unsafe.Pointer(&name.head), part, bytes) != 0 ||
		bpf.ProbeReadKernel(unsafe.Pointer(&name.tail), part, unsafe.Add(bytes, n-part)) != 0 {
		return false
	}
	name.len = n
	name.tailLen = part
	return true
}

func byteMatches(pattern, b uint8) bool {
	return pattern == '?' || pattern == b
}

func nameMatches(rule *fimRule, name *sandboxName) bool {
	prefixLen := uint32(rule.prefixLen)
	suffixLen := uint32(rule.suffixLen)
	if prefixLen > globMax || suffixLen > globMax {
		return true
	}
	if rule.wildcard != 0 {
		if name.len < prefixLen+suffixLen {
			return false
		}
	} else if name.len != prefixLen {
		return false
	}
	for i := uint32(0); i < globMax; i++ {
		if i >= prefixLen {
			break
		}
		if !byteMatches(rule.prefix[i], name.head[i]) {
			return false
		}
	}
	tailAt := name.tailLen - suffixLen
	for i := uint32(0); i < globMax; i++ {
		if i >= suffixLen {
			break
		}
		if !byteMatches(rule.suffix[i], name.tail[(tailAt+i)&(globMax-1)]) {
			return false
		}
	}
	return true
}

//go:noinline
func nameDenied(rules *sandboxPolicy, sandboxes uint64, op uint32, dentry unsafe.Pointer) bool {
	var name sandboxName
	nrFim := rules.nrFim
	if dentry == nil || !readName(dentry, &name) {
		return true
	}
	for i := uint32(0); i < fimMax; i++ {
		if i >= nrFim {
			break
		}
		rule := &rules.fim[i]
		if rule.sandboxes&sandboxes != 0 && uint32(rule.ops)&op != 0 &&
			nameMatches(rule, &name) {
			return true
		}
	}
	return false
}

// slotsDenyName reports whether a slot denies op on dentry to one of the
// task's sandboxes.
func slotsDenyName(active uint64, op uint32, dentry unsafe.Pointer) bool {
	denied := false
	var it bpf.IterNum
	it.New(0, sandboxSlotCount)
	for {
		slot, ok := it.Next()
		if !ok {
			break
		}
		rules, sandboxes := slotRules(uint32(slot), active)
		if rules != nil && sandboxes != 0 &&
			nameDenied(rules, sandboxes, op, dentry) {
			denied = true
			break
		}
	}
	it.Destroy()
	return denied
}

func nameVerdict(op uint32, dentry unsafe.Pointer) int32 {
	active := currentSandboxes()
	if active != 0 && slotsDenyName(active, op, dentry) {
		return -bpf.EACCES
	}
	return 0
}

//go:section lsm/inode_create
//export sandbox_create
func sandboxCreate(ctx unsafe.Pointer) int32 {
	if ret := int32(bpf.Arg(ctx, 4)); ret != 0 {
		return ret
	}
	return nameVerdict(fimCreate, bpf.ArgPointer(ctx, 2))
}

//go:section lsm/inode_mkdir
//export sandbox_mkdir
func sandboxMkdir(ctx unsafe.Pointer) int32 {
	if ret := int32(bpf.Arg(ctx, 4)); ret != 0 {
		return ret
	}
	return nameVerdict(fimCreate, bpf.ArgPointer(ctx, 2))
}

//go:section lsm/inode_symlink
//export sandbox_symlink
func sandboxSymlink(ctx unsafe.Pointer) int32 {
	if ret := int32(bpf.Arg(ctx, 4)); ret != 0 {
		return ret
	}
	return nameVerdict(fimCreate, bpf.ArgPointer(ctx, 2))
}

//go:section lsm/inode_mknod
//export sandbox_mknod
func sandboxMknod(ctx unsafe.Pointer) int32 {
	if ret := int32(bpf.Arg(ctx, 5)); ret != 0 {
		return ret
	}
	return nameVerdict(fimCreate, bpf.ArgPointer(ctx, 2))
}

// The second dentry is the new name.
//
//go:section lsm/inode_link
//export sandbox_link
func sandboxLink(ctx unsafe.Pointer) int32 {
	if ret := int32(bpf.Arg(ctx, 4)); ret != 0 {
		return ret
	}
	return nameVerdict(fimCreate, bpf.ArgPointer(ctx, 3))
}

//go:section lsm/inode_rename
//export sandbox_rename
func sandboxRename(ctx unsafe.Pointer) int32 {
	if ret := int32(bpf.Arg(ctx, 4)); ret != 0 {
		return ret
	}
	active := currentSandboxes()
	if active == 0 {
		return 0
	}
	if slotsDenyName(active, fimRename, bpf.ArgPointer(ctx, 1)) ||
		slotsDenyName(active, fimRename, bpf.ArgPointer(ctx, 3)) {
		return -bpf.EACCES
	}
	return 0
}

//go:section lsm/file_open
//export sandbox_open
func sandboxOpen(ctx unsafe.Pointer) int32 {
	ret := int32(bpf.Arg(ctx, 1))
	file := bpf.ArgPointer(ctx, 0)
	if ret != 0 || fileMode(file)&fmodeWrite == 0 {
		return ret
	}
	return nameVerdict(fimWrite, fileDentry(file))
}

//go:section lsm/inode_setattr
//export sandbox_truncate
func sandboxTruncate(ctx unsafe.Pointer) int32 {
	ret := int32(bpf.Arg(ctx, 3))
	if ret != 0 || iattrValid(bpf.ArgPointer(ctx, 2))&attrSize == 0 {
		return ret
	}
	return nameVerdict(fimWrite, bpf.ArgPointer(ctx, 1))
}

func main() {}

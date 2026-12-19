// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// Records the JVMs on the host and the shirudo Java agents they open.
#![no_std]

use core::ffi::c_void;
use core::mem::{MaybeUninit, size_of};
use core::ptr::{addr_of_mut, write_volatile};
use core::sync::atomic::{AtomicU64, Ordering};

use bpf_progs::address::KernelAddr;
use bpf_progs::arena::Arena;
use bpf_progs::atomic::AtomicTaskValue;
use bpf_progs::helpers::raw::bpf_dynptr_from_mem;
use bpf_progs::helpers::{LoopControl, current_task, ktime_get_boot_ns};
use bpf_progs::iter::{ALL_PROCESSES, RcuGuard, TaskIter, VmaIter};
use bpf_progs::kfunc::bpf_dynptr;
use bpf_progs::maps::storage;
use bpf_progs::{Kptr, Result};

bpf_progs::license!("Dual BSD/GPL");
bpf_progs::arena_map!(static obs_i_arena: 40, 0x100000000);
bpf_progs::task_iterator_support!();

const CAPACITY: u32 = 512;
const STEPS: u32 = 16;
const AGENTS: u32 = 4;
const NAME_LEN: usize = 40;
const AGENT_SIZE: u32 = 56;
const SLOT_SIZE: u32 = 288;
const TABLE_SIZE: u32 = 8 + CAPACITY * SLOT_SIZE;
const TABLE_PAGES: u32 = (TABLE_SIZE + 4095) / 4096;
const STATE_MASK: u64 = 3;
const CLAIMED: u64 = 1;
const LIVE: u64 = 2;
const GEN_STEP: u64 = 4;
const REF_NONE: u32 = 0;
const REF_CLAIMING: u32 = 1;
const REF_READY: u32 = 2;
const REF_FAILED: u32 = 3;
const REF_ENDED: u32 = 4;
const EINVAL: i32 = 22;
const ENOMEM: i32 = 12;
const EBUSY: i32 = 16;
const SERIAL_MAGIC: u32 = 0x5a4c5253;
const SERIAL_VERSION: u32 = 1;
const SERIAL_PAYLOAD: usize = 4032;
const RECORD: u32 = 256;
const PER_PAGE: u32 = (SERIAL_PAYLOAD as u32 / RECORD) - 1;

#[repr(C)]
#[derive(Clone, Copy, bpf_progs::Pod)]
struct JvmRef {
    seq: u64,
    idx: u32,
    state: u32,
}

#[repr(C)]
#[derive(Clone, Copy, bpf_progs::Pod)]
struct Scratch {
    label: [u8; 64],
}

#[repr(C)]
#[derive(Clone, Copy, bpf_progs::Pod)]
struct SerialChunk {
    magic: u32,
    version: u32,
    flags: u32,
    status: i32,
    chunk_index: u32,
    total_chunks: u32,
    bytes_total: u32,
    bytes_in_chunk: u32,
    page_index: u32,
    reserved: u32,
    cursor: u64,
    next_cursor: u64,
    invocation_id: u64,
    data: [u8; SERIAL_PAYLOAD],
}
const _: () = assert!(size_of::<SerialChunk>() == 4096);

#[repr(C)]
pub struct SerializeCtx {
    magic: u32,
    version: u32,
    flags: u32,
    max_chunks: u32,
    chunk_payload_size: u32,
    page_index: u32,
    cursor: u64,
    invocation_id: u64,
}
const _: () = assert!(size_of::<SerializeCtx>() == 40);

#[repr(C)]
pub struct DecoderManifest {
    magic: u32,
    version: u16,
    language: u16,
    api_version: u16,
    input_format: u16,
    export_signal: u16,
    reserved: u16,
    upatch: [u8; 64],
    map: [u8; 16],
    source: [u8; 64],
    entrypoint: [u8; 32],
}

const fn name<const N: usize>(text: &[u8]) -> [u8; N] {
    let mut result = [0; N];
    let mut i = 0;
    while i < text.len() {
        result[i] = text[i];
        i += 1;
    }
    result
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".rodata")]
pub static jvms_decoder: DecoderManifest = DecoderManifest {
    magic: 0x44434544,
    version: 1,
    language: 1,
    api_version: 1,
    input_format: 1,
    export_signal: 1,
    reserved: 0,
    upatch: name(b"java-watch"),
    map: name(b"jvms"),
    source: name(b"decoders/jvms.lua"),
    entrypoint: name(b"decode"),
};

#[unsafe(link_section = ".rodata")]
static XATTR_SEAL: [u8; 21] = *b"security.bpf.shirudo\0";

bpf_progs::maps! {
    static obs_i_jvm_task: AtomicTaskStorage<JvmRef>;
    static obs_i_jvm_scr: TaskStorage<Scratch>;
    static jvms: Array<u8, 1>;
    static shirudo_ser: Array<SerialChunk, 1>;
}

bpf_progs::kernel_types! {
    struct file { f_path: Embed<path>, f_inode: Kptr<inode>, }
    struct path { dentry: Kptr<dentry>, }
    struct dentry { d_name: Embed<qstr>, d_parent: Kptr<dentry>, }
    struct qstr { len: u32, name: Addr, }
    struct inode { i_ino: u64, i_sb: Kptr<super_block>, }
    struct super_block { s_dev: u32, }
    struct task_struct { group_leader: Kptr<task_struct>, tgid: i32,
        start_boottime: u64, real_cred: Kptr<cred>, cgroups: Kptr<css_set>,
        nsproxy: Kptr<nsproxy>, mm: Addr, signal: Kptr<signal_struct>, }
    struct cred { euid: Embed<kuid_t>, }
    struct kuid_t { val: u32, }
    struct css_set { dfl_cgrp: Kptr<cgroup>, }
    struct cgroup { kn: Kptr<kernfs_node>, }
    struct kernfs_node { id: u64, }
    struct nsproxy { mnt_ns: Kptr<mnt_namespace>, }
    struct mnt_namespace { ns: Embed<ns_common>, }
    struct ns_common { inum: u32, }
    struct signal_struct { live: Embed<atomic_t>, }
    struct atomic_t { counter: i32, }
    struct vm_area_struct { vm_file: Kptr<file>, vm_flags: u64, }
    struct linux_binprm {}
}
bpf_progs::kernel_typedefs!(kuid_t, atomic_t);

bpf_progs::kfunc! {
    fn bpf_get_file_xattr(file: Kptr<file>, name: *const u8, value: *mut bpf_dynptr) -> i32;
}

static TABLE: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
fn table() -> Option<Arena> {
    let address = TABLE.load(Ordering::Acquire);
    if address == 0 {
        obs_i_arena.bind();
        return None;
    }
    // SAFETY: the initialization program publishes an allocation that is
    // never freed while this upatch is loaded.
    Some(unsafe { Arena::from_raw(address, TABLE_SIZE) })
}

#[inline(always)]
fn slot(index: u32) -> u32 {
    8 + (index & (CAPACITY - 1)) * SLOT_SIZE
}

#[inline(always)]
fn agent(index: u32, number: u32) -> u32 {
    slot(index) + 64 + number * AGENT_SIZE
}

#[inline(always)]
fn ref_ptr<'a>(
    guard: &'a RcuGuard,
    task: Kptr<task_struct>,
    create: bool,
) -> Option<AtomicTaskValue<'a, JvmRef>> {
    obs_i_jvm_task.get(guard, task, if create { storage::GET_F_CREATE } else { 0 })
}

#[inline(always)]
fn leave(reference: &AtomicTaskValue<JvmRef>, state: u32) -> bool {
    reference.compare_exchange(
        bpf_progs::task_atomic_field!(JvmRef, state: u32),
        REF_CLAIMING,
        state,
    ) == REF_CLAIMING
}

#[inline(always)]
fn free(index: u32, seq: u64) -> bool {
    if seq & STATE_MASK != LIVE {
        return false;
    }
    let Some(table) = table() else {
        return false;
    };
    table.cmpxchg_u64(slot(index), seq, (seq & !STATE_MASK).wrapping_add(GEN_STEP)) == Some(seq)
}

struct Found<'a> {
    task: Kptr<'a, task_struct>,
    leader: Kptr<'a, task_struct>,
    jvm_ino: u64,
    jvm_dev: u32,
    scanned: u32,
}

#[inline(always)]
fn fill(table: Arena, index: u32, found: &Found) {
    let at = slot(index);
    let euid = found.task.real_cred().map(|c| c.euid().val()).unwrap_or(0);
    let cgroup = found
        .task
        .cgroups()
        .and_then(|c| c.dfl_cgrp())
        .and_then(|c| c.kn())
        .map(|n| n.id())
        .unwrap_or(0);
    let mnt = found
        .task
        .nsproxy()
        .and_then(|n| n.mnt_ns())
        .map(|n| n.ns().inum())
        .unwrap_or(0);
    let _ = table.write_u32(at + 8, found.leader.tgid() as u32);
    let _ = table.write_u32(at + 12, euid);
    let _ = table.write_u64(at + 16, found.leader.start_boottime());
    let _ = table.write_u64(at + 24, cgroup);
    let _ = table.write_u64(at + 32, ktime_get_boot_ns());
    let _ = table.write_u32(at + 40, mnt);
    let _ = table.write_u32(at + 44, found.jvm_dev);
    let _ = table.write_u64(at + 48, found.jvm_ino);
    let _ = table.write_u32(at + 56, 0);
    let _ = table.write_u32(at + 60, found.scanned);
    for i in 0..AGENTS {
        let a = agent(index, i);
        let _ = table.write_u64(a, 0);
        let _ = table.write_u32(a + 8, 0);
        let _ = table.write_u32(a + 12, 0);
    }
}

#[inline(always)]
fn claim(found: &Found, reference: &AtomicTaskValue<JvmRef>) {
    let Some(table) = table() else {
        leave(reference, REF_NONE);
        return;
    };
    let start = (found.leader.tgid() as u32).wrapping_mul(0x9e3779b1) >> 23;
    for i in 0..STEPS {
        let index = (start + i) & (CAPACITY - 1);
        let at = slot(index);
        let seq = table.read_u64(at).unwrap_or(0);
        if seq & STATE_MASK != 0 || table.cmpxchg_u64(at, seq, seq + CLAIMED) != Some(seq) {
            continue;
        }
        fill(table, index, found);
        let _ = table.store_release_u64(at, seq + LIVE);
        reference.store(bpf_progs::task_atomic_field!(JvmRef, idx: u32), index);
        reference.store(bpf_progs::task_atomic_field!(JvmRef, seq: u64), seq + LIVE);
        if !leave(reference, REF_READY) {
            free(index, seq + LIVE);
        }
        return;
    }
    let _ = table.fetch_add_u32(0, 1);
    leave(reference, REF_FAILED);
}

#[inline(always)]
fn end_ref(reference: &AtomicTaskValue<JvmRef>) {
    let state = bpf_progs::task_atomic_field!(JvmRef, state: u32);
    if reference.compare_exchange(state, REF_CLAIMING, REF_ENDED) == REF_CLAIMING {
        return;
    }
    if reference.load(state) == REF_READY {
        free(
            reference.load(bpf_progs::task_atomic_field!(JvmRef, idx: u32)),
            reference.load(bpf_progs::task_atomic_field!(JvmRef, seq: u64)),
        );
    }
}

#[inline(always)]
fn free_process(tgid: u32, start_ns: u64) {
    let Some(table) = table() else {
        return;
    };
    let start = tgid.wrapping_mul(0x9e3779b1) >> 23;
    for i in 0..STEPS {
        let index = (start + i) & (CAPACITY - 1);
        let at = slot(index);
        let seq = table.load_acquire_u64(at).unwrap_or(0);
        if seq & STATE_MASK == LIVE
            && table.read_u32(at + 8) == Some(tgid)
            && table.read_u64(at + 16) == Some(start_ns)
        {
            free(index, seq);
        }
    }
}

#[inline(always)]
fn read_kernel<const N: usize>(address: KernelAddr) -> Option<[u8; N]> {
    address.probe_read::<[u8; N]>()
}

#[inline(always)]
fn dentry_is(dentry: Option<Kptr<dentry>>, want: &[u8]) -> bool {
    let Some(dentry) = dentry else {
        return false;
    };
    let q = dentry.d_name();
    if q.len() as usize != want.len() || want.len() > 16 || q.name() == KernelAddr::new(0) {
        return false;
    }
    let mut bytes = [0u8; 16];
    if !q.name().probe_read_bytes(&mut bytes, want.len() as u32) {
        return false;
    }
    for i in 0..16 {
        if i >= want.len() {
            break;
        }
        if bytes[i] != want[i] {
            return false;
        }
    }
    true
}

#[inline(always)]
fn libjvm(file: Kptr<file>) -> bool {
    dentry_is(file.f_path().dentry(), b"libjvm.so")
}

#[inline(always)]
fn in_agent_dir(file: Kptr<file>) -> bool {
    let Some(dentry) = file.f_path().dentry() else {
        return false;
    };
    let q = dentry.d_name();
    let len = q.len();
    if len < 5 {
        return false;
    }
    let Some(tail) = read_kernel::<4>(q.name().wrapping_add(u64::from(len - 4))) else {
        return false;
    };
    tail == *b".jar" && dentry_is(dentry.d_parent(), b"shirudo-java")
}

#[inline(always)]
fn sealed(file: Kptr<file>) -> bool {
    let scratch = obs_i_jvm_scr.get_current_ptr(current_task(), storage::GET_F_CREATE);
    if scratch.is_null() {
        return false;
    }
    let mut dynptr = MaybeUninit::<bpf_dynptr>::uninit();
    // SAFETY: scratch holds 64 writable map bytes, and dynptr is stack memory.
    if unsafe { bpf_dynptr_from_mem(scratch.cast(), 64, 0, dynptr.as_mut_ptr().cast()) } != 0 {
        return false;
    }
    // SAFETY: file is a kernel pointer, the name is NUL terminated in rodata,
    // and dynptr was initialized by bpf_dynptr_from_mem.
    unsafe { bpf_get_file_xattr(file, XATTR_SEAL.as_ptr(), dynptr.as_mut_ptr()) == 64 }
}

#[inline(always)]
fn task_ref(guard: &RcuGuard, task: Kptr<task_struct>) -> Option<JvmRef> {
    let leader = task.group_leader()?;
    let reference = ref_ptr(guard, leader, false)?;
    if reference.load(bpf_progs::task_atomic_field!(JvmRef, state: u32)) != REF_READY {
        return None;
    }
    Some(JvmRef {
        seq: reference.load(bpf_progs::task_atomic_field!(JvmRef, seq: u64)),
        idx: reference.load(bpf_progs::task_atomic_field!(JvmRef, idx: u32)),
        state: REF_READY,
    })
}

#[inline(always)]
fn add_agent(reference: &JvmRef, file: Kptr<file>) {
    let Some(table) = table() else {
        return;
    };
    if table.read_u64(slot(reference.idx)) != Some(reference.seq) {
        return;
    }
    let Some(inode) = file.f_inode() else {
        return;
    };
    let ino = inode.i_ino();
    for i in 0..AGENTS {
        let at = agent(reference.idx, i);
        let old = table.read_u64(at).unwrap_or(0);
        if old == ino {
            return;
        }
        if old != 0 {
            continue;
        }
        let old = table.cmpxchg_u64(at, 0, ino).unwrap_or(0);
        if old == ino {
            return;
        }
        if old != 0 {
            continue;
        }
        let mut bytes = [0u8; NAME_LEN];
        if let Some(dentry) = file.f_path().dentry() {
            let q = dentry.d_name();
            if q.name() != KernelAddr::new(0) {
                let _ = q.name().probe_read_str(&mut bytes);
            }
            if q.len() >= NAME_LEN as u32 {
                let _ = table.write_u32(at + 12, 1);
            }
        }
        for word in 0..5 {
            let pos = word * 8;
            let value = u64::from_ne_bytes([
                bytes[pos],
                bytes[pos + 1],
                bytes[pos + 2],
                bytes[pos + 3],
                bytes[pos + 4],
                bytes[pos + 5],
                bytes[pos + 6],
                bytes[pos + 7],
            ]);
            let _ = table.write_u64(at + 16 + (word as u32) * 8, value);
        }
        let _ = table.store_release_u32(at + 8, 1);
        return;
    }
    let _ = table.write_u32(slot(reference.idx) + 56, 1);
}

bpf_progs::lsm!(
    mmap_file,
    fn jw_mmap_file(file: Option<Kptr<file>>, prot: u64, prev: Result) -> Result {
        prev?;
        let Some(file) = file else {
            return Ok(());
        };
        if prot & 4 == 0 || !libjvm(file) {
            return Ok(());
        }
        let guard = RcuGuard::lock();
        let task = current_task().as_kptr::<task_struct>(&guard);
        let Some(leader) = task.group_leader() else {
            return Ok(());
        };
        let Some(inode) = file.f_inode() else {
            return Ok(());
        };
        let found = Found {
            task,
            leader,
            jvm_ino: inode.i_ino(),
            jvm_dev: inode.i_sb().map(|s| s.s_dev()).unwrap_or(0),
            scanned: 0,
        };
        let Some(reference) = ref_ptr(&guard, leader, true) else {
            return Ok(());
        };
        if reference.compare_exchange(
            bpf_progs::task_atomic_field!(JvmRef, state: u32),
            REF_NONE,
            REF_CLAIMING,
        ) == REF_NONE
        {
            claim(&found, &reference);
        }
        Ok(())
    }
);

bpf_progs::lsm_sleepable!(
    file_open,
    fn jw_file_open(file: Option<Kptr<file>>, prev: Result) -> Result {
        prev?;
        let Some(file) = file else {
            return Ok(());
        };
        let guard = RcuGuard::lock();
        let task = current_task().as_kptr::<task_struct>(&guard);
        let reference = task_ref(&guard, task);
        drop(guard);
        if let Some(reference) = reference {
            if in_agent_dir(file) && sealed(file) {
                add_agent(&reference, file);
            }
        }
        Ok(())
    }
);

bpf_progs::lsm_void!(
    bprm_committed_creds,
    fn jw_exec() {
        let guard = RcuGuard::lock();
        let task = current_task().as_kptr::<task_struct>(&guard);
        let Some(reference) = ref_ptr(&guard, task, false) else {
            free_process(task.tgid() as u32, task.start_boottime());
            return;
        };
        end_ref(&reference);
        let _ = obs_i_jvm_task.delete(&guard, task);
    }
);

bpf_progs::tp_btf!(
    sched_process_exit,
    fn jw_exit(task: Option<Kptr<task_struct>>, group_dead: bool) {
        if !group_dead {
            return;
        }
        let Some(task) = task else {
            return;
        };
        let guard = RcuGuard::lock();
        let Some(leader) = task.group_leader() else {
            return;
        };
        if let Some(reference) = ref_ptr(&guard, leader, false) {
            end_ref(&reference);
        }
    }
);

#[inline(always)]
fn put32(chunk: *mut SerialChunk, offset: u32, value: u32) {
    // SAFETY: callers bound offset to an aligned u32 within the chunk payload.
    unsafe {
        write_volatile(
            addr_of_mut!((*chunk).data)
                .cast::<u8>()
                .add(offset as usize)
                .cast::<u32>(),
            value,
        )
    }
}

#[inline(always)]
fn put64(chunk: *mut SerialChunk, offset: u32, value: u64) {
    // SAFETY: callers bound offset to an aligned u64 within the chunk payload.
    unsafe {
        write_volatile(
            addr_of_mut!((*chunk).data)
                .cast::<u8>()
                .add(offset as usize)
                .cast::<u64>(),
            value,
        )
    }
}

#[inline(always)]
fn emit_slot(table: Arena, chunk: *mut SerialChunk, offset: u32, index: u32) -> bool {
    let at = slot(index);
    let seq = table.load_acquire_u64(at).unwrap_or(0);
    if seq & STATE_MASK != LIVE {
        return false;
    }
    put32(chunk, offset, index);
    put32(chunk, offset + 8, table.read_u32(at + 8).unwrap_or(0));
    put32(chunk, offset + 12, table.read_u32(at + 12).unwrap_or(0));
    put64(chunk, offset + 16, table.read_u64(at + 16).unwrap_or(0));
    put64(chunk, offset + 24, table.read_u64(at + 24).unwrap_or(0));
    put64(chunk, offset + 32, table.read_u64(at + 32).unwrap_or(0));
    put32(chunk, offset + 40, table.read_u32(at + 40).unwrap_or(0));
    put32(chunk, offset + 44, table.read_u32(at + 44).unwrap_or(0));
    put64(chunk, offset + 48, table.read_u64(at + 48).unwrap_or(0));
    let mut flags = 1u32;
    if table.read_u32(at + 56).unwrap_or(0) != 0 {
        flags |= 2;
    }
    if table.read_u32(at + 60).unwrap_or(0) != 0 {
        flags |= 4;
    }
    let mut count = 0;
    for i in 0..AGENTS {
        let a = agent(index, i);
        if table.load_acquire_u32(a + 8).unwrap_or(0) == 0 {
            continue;
        }
        let out = offset + 64 + count * 48;
        put64(chunk, out, table.read_u64(a).unwrap_or(0));
        for word in 0..5 {
            put64(
                chunk,
                out + 8 + word * 8,
                table.read_u64(a + 16 + word * 8).unwrap_or(0),
            );
        }
        if table.read_u32(a + 12).unwrap_or(0) != 0 {
            flags |= 1 << (8 + count);
        }
        count += 1;
    }
    put32(chunk, offset + 4, flags);
    put32(chunk, offset + 56, count);
    put32(chunk, offset + 60, 0);
    table.fetch_add_u64(at, 0) == Some(seq)
}

struct Emit {
    table: Arena,
    start: u32,
    next: u32,
    out: u32,
    ret: i32,
}

#[inline(always)]
fn emit_callback(scanned: u32, emit: &mut Emit) -> LoopControl {
    let index = emit.start + scanned;
    if index >= CAPACITY {
        emit.next = CAPACITY;
        return LoopControl::Break;
    }
    if emit.out >= PER_PAGE {
        emit.next = index;
        return LoopControl::Break;
    }
    emit.next = index + 1;
    let chunk = shirudo_ser.get_ptr(0);
    if chunk.is_null() {
        emit.ret = -ENOMEM;
        return LoopControl::Break;
    }
    let offset = core::hint::black_box((emit.out + 1) * RECORD);
    if offset > SERIAL_PAYLOAD as u32 - RECORD {
        return LoopControl::Break;
    }
    if emit_slot(emit.table, chunk, offset, index) {
        emit.out += 1;
    }
    LoopControl::Continue
}

#[inline(always)]
fn metadata(chunk: *mut SerialChunk, ctx: &SerializeCtx, flags: u32, bytes: u32, next: u64) {
    // SAFETY: chunk is a live map value; the serializer owns this invocation.
    unsafe {
        write_volatile(addr_of_mut!((*chunk).magic), SERIAL_MAGIC);
        write_volatile(addr_of_mut!((*chunk).version), SERIAL_VERSION);
        write_volatile(addr_of_mut!((*chunk).flags), flags);
        write_volatile(addr_of_mut!((*chunk).status), 0);
        write_volatile(addr_of_mut!((*chunk).chunk_index), 0);
        write_volatile(addr_of_mut!((*chunk).total_chunks), 1);
        write_volatile(addr_of_mut!((*chunk).bytes_total), bytes);
        write_volatile(addr_of_mut!((*chunk).bytes_in_chunk), bytes);
        write_volatile(addr_of_mut!((*chunk).page_index), ctx.page_index);
        write_volatile(addr_of_mut!((*chunk).reserved), 0);
        write_volatile(addr_of_mut!((*chunk).cursor), ctx.cursor);
        write_volatile(addr_of_mut!((*chunk).next_cursor), next);
        write_volatile(addr_of_mut!((*chunk).invocation_id), ctx.invocation_id);
    }
}

#[inline(always)]
fn serial_error(chunk: *mut SerialChunk, ctx: &SerializeCtx, status: i32) -> i32 {
    metadata(chunk, ctx, 1, 0, ctx.cursor);
    // SAFETY: chunk is a live map value.
    unsafe { write_volatile(addr_of_mut!((*chunk).status), status) };
    status
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "syscall")]
pub unsafe extern "C" fn shirudo_serialize__jvms(ctx: *const SerializeCtx) -> i32 {
    if ctx.is_null() {
        return -EINVAL;
    }
    // SAFETY: the kernel passes a valid syscall program context.
    let ctx = unsafe { &*ctx };
    if ctx.magic != SERIAL_MAGIC
        || ctx.version != SERIAL_VERSION
        || ctx.chunk_payload_size != SERIAL_PAYLOAD as u32
    {
        return -EINVAL;
    }
    let chunk = shirudo_ser.get_ptr(0);
    if chunk.is_null() {
        return -ENOMEM;
    }
    if ctx.max_chunks < 1 || ctx.cursor > u64::from(CAPACITY) {
        return serial_error(chunk, ctx, -EINVAL);
    }
    let Some(table) = table() else {
        return serial_error(chunk, ctx, -ENOMEM);
    };
    let mut emit = Emit {
        table,
        start: ctx.cursor as u32,
        next: CAPACITY,
        out: 0,
        ret: 0,
    };
    if emit.start < CAPACITY {
        let ret = bpf_progs::bpf_loop!(CAPACITY - emit.start, &mut emit, emit_callback, Emit);
        if ret < 0 || emit.ret != 0 {
            return serial_error(chunk, ctx, if ret < 0 { ret as i32 } else { emit.ret });
        }
    }
    put32(chunk, 0, 0x534d564a);
    put32(chunk, 4, 1 | (64 << 16));
    put32(chunk, 8, RECORD | (PER_PAGE << 16));
    put32(chunk, 12, CAPACITY);
    put32(chunk, 16, table.read_u32(0).unwrap_or(0));
    put32(chunk, 20, AGENTS);
    // SAFETY: the helper takes no arguments.
    put64(chunk, 24, ktime_get_boot_ns());
    put32(chunk, 32, table.read_u32(4).unwrap_or(0));
    metadata(
        chunk,
        ctx,
        u32::from(emit.next >= CAPACITY),
        (emit.out + 1) * RECORD,
        u64::from(emit.next),
    );
    0
}

#[inline(always)]
fn find_libjvm(task: Kptr<task_struct>) -> core::result::Result<Option<(u32, u64)>, i32> {
    let mut vmas = core::pin::pin!(VmaIter::new());
    // SAFETY: task is a live task pointer under RCU.
    let ret = unsafe { vmas.as_mut().start(task.as_ptr().cast(), 0) };
    if ret != 0 {
        return Err(ret);
    }
    loop {
        let ptr = vmas.as_mut().next();
        if ptr.is_null() {
            return Ok(None);
        }
        // SAFETY: the iterator returned a live vm_area_struct under RCU.
        let vma: Kptr<vm_area_struct> = unsafe { Kptr::from_raw(ptr.cast()) };
        if vma.vm_flags() & 4 == 0 {
            continue;
        }
        let Some(file) = vma.vm_file() else {
            continue;
        };
        if !libjvm(file) {
            continue;
        }
        let Some(inode) = file.f_inode() else {
            continue;
        };
        return Ok(Some((
            inode.i_sb().map(|s| s.s_dev()).unwrap_or(0),
            inode.i_ino(),
        )));
    }
}

#[inline(always)]
fn scan_process(table: Arena, task: Kptr<task_struct>, guard: &RcuGuard) {
    let mm = task.mm();
    if mm == KernelAddr::new(0) {
        return;
    }
    let (dev, ino) = match find_libjvm(task) {
        Ok(Some(found)) => found,
        Err(ret) if ret == -EBUSY => {
            let _ = table.fetch_add_u32(4, 1);
            return;
        }
        _ => return,
    };
    let Some(reference) = ref_ptr(guard, task, true) else {
        let _ = table.fetch_add_u32(4, 1);
        return;
    };
    if reference.compare_exchange(
        bpf_progs::task_atomic_field!(JvmRef, state: u32),
        REF_NONE,
        REF_CLAIMING,
    ) != REF_NONE
    {
        return;
    }
    if task.signal().map(|s| s.live().counter()).unwrap_or(0) == 0 || task.mm() != mm {
        leave(&reference, REF_NONE);
        return;
    }
    claim(
        &Found {
            task,
            leader: task,
            jvm_ino: ino,
            jvm_dev: dev,
            scanned: 1,
        },
        &reference,
    );
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "syscall")]
pub extern "C" fn shirudo_test__java_watch(_ctx: *mut c_void) -> i32 {
    if TABLE.load(Ordering::Acquire) != 0 {
        return 0;
    }
    // SAFETY: TABLE_PAGES covers TABLE_SIZE on pages of at least 4 KiB,
    // and this upatch never frees its arena allocation.
    let Some(table) = (unsafe { obs_i_arena.allocate(TABLE_PAGES, TABLE_SIZE) }) else {
        return -ENOMEM;
    };
    TABLE.store(table.address(), Ordering::Release);
    let guard = RcuGuard::lock();
    let mut tasks = core::pin::pin!(TaskIter::new());
    // SAFETY: ALL_PROCESSES accepts null, and the RCU guard is held.
    let ret = unsafe { tasks.as_mut().start(core::ptr::null(), ALL_PROCESSES) };
    if ret != 0 {
        return 0;
    }
    loop {
        let ptr = tasks.as_mut().next();
        if ptr.is_null() {
            break;
        }
        // SAFETY: the iterator returned a live task under RCU.
        scan_process(table, unsafe { Kptr::from_raw(ptr.cast()) }, &guard);
    }
    0
}

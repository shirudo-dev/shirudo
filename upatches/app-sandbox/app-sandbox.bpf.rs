// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// app-sandbox in Rust: the programs of app-sandbox.bpf.c with the same
// behavior and the same sandbox_policy layout, so gen_policy.py and
// sandbox.toml serve both. A task that carries a sandbox's policy bit
// executes only the files its sandbox names, connects only to the
// networks it names, and does not create, rename or open for writing a
// file whose name matches a pattern it denies.
#![no_std]

use core::mem::{MaybeUninit, size_of};
use core::ptr::{addr_of, read_volatile};

use bpf_progs::address::KernelAddr;
use bpf_progs::errno::EACCES;
use bpf_progs::helpers::current_task;
use bpf_progs::helpers::raw::bpf_dynptr_from_mem;
use bpf_progs::kfunc::bpf_dynptr;
use bpf_progs::maps::{map_flags, storage};
use bpf_progs::{Kptr, Result};

bpf_progs::license!("Dual BSD/GPL");

const SANDBOX_MAX: usize = 32;
const SANDBOX_NET_MAX: usize = 128;
const SANDBOX_FIM_MAX: usize = 64;
const SANDBOX_GLOB_MAX: usize = 32;

const SANDBOX_FIM_CREATE: u8 = 0x1;
const SANDBOX_FIM_RENAME: u8 = 0x2;
const SANDBOX_FIM_WRITE: u8 = 0x4;

const ENODATA: i32 = 61;
const EOPNOTSUPP: i32 = 95;
const AF_UNSPEC: u16 = 0;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const AF_PACKET: i32 = 17;
const SOCK_RAW: i32 = 3;
const SOCK_TYPE_MASK: i32 = 0xf;
const FMODE_WRITE: u32 = 0x2;
const ATTR_SIZE: u32 = 0x8;
const NAME_MAX: u32 = 255;

#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct Sandboxes(u64);

// SAFETY: the single u64 accepts every bit pattern and has no padding.
unsafe impl bpf_progs::Pod for Sandboxes {}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct FilePolicy(u64);

impl Sandboxes {
    fn current() -> Option<Self> {
        let policy = shirudo_task_policy.get_current(current_task(), 0)?;
        Self(policy.active).within(sandbox_policy.sandboxes())
    }

    fn within(self, other: Self) -> Option<Self> {
        let bits = self.0 & other.0;
        if bits == 0 { None } else { Some(Self(bits)) }
    }
}

// gen_policy.py packs these structs byte for byte, as for the C programs.
#[derive(Clone, Copy, bpf_progs::ReadOnly)]
#[repr(C)]
pub struct sandbox_exec_rule {
    sandbox: Sandboxes,
    allowed: u64,
}

// Addresses in network byte order, IPv4 as ::ffff:a.b.c.d, compared as
// two native 64-bit halves like the C union.
#[derive(Clone, Copy, bpf_progs::ReadOnly)]
#[repr(C)]
pub struct sandbox_net_rule {
    sandboxes: Sandboxes,
    addr: [u64; 2],
    mask: [u64; 2],
}

#[derive(Clone, Copy, bpf_progs::ReadOnly)]
#[repr(C)]
pub struct sandbox_fim_rule {
    sandboxes: Sandboxes,
    ops: u8,
    prefix_len: u8,
    suffix_len: u8,
    wildcard: u8,
    reserved: [u8; 4],
    prefix: [u8; SANDBOX_GLOB_MAX],
    suffix: [u8; SANDBOX_GLOB_MAX],
}

#[repr(C)]
#[derive(bpf_progs::ReadOnly)]
pub struct sandbox_policy {
    sandboxes: Sandboxes,
    exec_enforced: Sandboxes,
    net_enforced: Sandboxes,
    nr_exec: u32,
    nr_net: u32,
    nr_fim: u32,
    reserved: u32,
    exec: [sandbox_exec_rule; SANDBOX_MAX],
    net: [sandbox_net_rule; SANDBOX_NET_MAX],
    fim: [sandbox_fim_rule; SANDBOX_FIM_MAX],
}

const _: () = assert!(size_of::<sandbox_policy>() == 40 + 16 * 32 + 40 * 128 + 80 * 64);

/// The rules, written into .rodata by gen_policy.py at build time and
/// frozen at load. Every read is volatile, as C's `const volatile`: the
/// compiler would otherwise fold the zeros of the initializer.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".rodata")]
pub static sandbox_policy: sandbox_policy = unsafe { core::mem::zeroed() };

/// The xattr name: in the frozen .rodata, as `name__str` requires.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".rodata")]
pub static sandbox_xattr_policy: [u8; 28] = *b"security.bpf.shirudo.policy\0";

#[derive(Clone, Copy, bpf_progs::Pod)]
#[repr(C)]
pub struct task_policy {
    active: u64,
    candidate: u64,
}

#[derive(Clone, Copy, bpf_progs::Pod)]
#[repr(C)]
pub struct sandbox_label_value {
    bits: u64,
}

bpf_progs::maps! {
    /// shirudo's policy bits of each task, bound at load to the shared map.
    pub static shirudo_task_policy: TaskStorage<task_policy>;
    /// Declared so the build finds both shared policy maps.
    pub static shirudo_sock_policy: SkStorage<u64, { map_flags::CLONE }>;
    /// bpf_dynptr_from_mem() takes map memory only, and the exec hook
    /// sleeps.
    pub static sandbox_label: TaskStorage<sandbox_label_value>;
}

bpf_progs::kernel_types! {
    struct linux_binprm {
        file: Kptr<file>,
    }
    struct file {
        f_mode: u32,
        f_path: Embed<path>,
    }
    struct path {
        dentry: Kptr<dentry>,
    }
    struct dentry {
        d_name: Embed<qstr>,
    }
    struct qstr {
        len: u32,
        name: Addr,
    }
    struct socket {
        sk: Kptr<sock>,
    }
    struct sock {
        __sk_common: Embed<sock_common>,
    }
    struct sock_common {
        skc_family: u16,
    }
    struct msghdr {
        msg_name: Addr,
        msg_namelen: i32,
    }
    struct iattr {
        ia_valid: u32,
    }
    struct inode {}
}

bpf_progs::kfunc! {
    fn bpf_get_file_xattr(file: Kptr<file>, name: *const u8, value: *mut bpf_dynptr) -> i32;
}

fn file_policy_bits(file: Kptr<file>) -> Option<FilePolicy> {
    let label = sandbox_label.get_current_ptr(current_task(), storage::GET_F_CREATE);
    if label.is_null() {
        return None;
    }
    let mut value = MaybeUninit::<bpf_dynptr>::uninit();
    // SAFETY: label points to 8 bytes of map memory; value is stack the
    // helper initializes.
    if unsafe { bpf_dynptr_from_mem(label.cast(), 8, 0, value.as_mut_ptr().cast()) } != 0 {
        return None;
    }
    // SAFETY: file is the hook's BTF pointer, the name a NUL-terminated
    // string in the frozen .rodata, value the dynptr made above.
    let len =
        unsafe { bpf_get_file_xattr(file, sandbox_xattr_policy.as_ptr(), value.as_mut_ptr()) };
    if len == -ENODATA || len == -EOPNOTSUPP {
        return Some(FilePolicy(0));
    }
    if len != 8 {
        return None;
    }
    // SAFETY: label is non-null map memory of the value type.
    Some(FilePolicy(unsafe {
        read_volatile(addr_of!((*label).bits))
    }))
}

fn exec_allowed(sandboxes: Sandboxes, file_bits: FilePolicy) -> bool {
    let nr_exec = sandbox_policy.nr_exec() as usize;
    for i in 0..SANDBOX_MAX {
        if i >= nr_exec {
            break;
        }
        let Some(rule) = sandbox_policy.exec(i) else {
            return false;
        };
        if sandboxes.within(rule.sandbox()).is_some() && file_bits.0 & rule.allowed() == 0 {
            return false;
        }
    }
    true
}

// The kernel calls it for a script and again for each interpreter.
bpf_progs::lsm_sleepable!(
    bprm_check_security,
    fn sandbox_exec(bprm: Option<Kptr<linux_binprm>>, prev: Result) -> Result {
        prev?;
        let Some(sandboxes) =
            Sandboxes::current().and_then(|s| s.within(sandbox_policy.exec_enforced()))
        else {
            return Ok(());
        };
        let file = bprm.ok_or(EACCES)?.file().ok_or(EACCES)?;
        let file_bits = file_policy_bits(file).ok_or(EACCES)?;
        if exec_allowed(sandboxes, file_bits) {
            Ok(())
        } else {
            Err(EACCES)
        }
    }
);

fn net_allowed(sandboxes: Sandboxes, addr: &[u64; 2]) -> bool {
    let nr_net = sandbox_policy.nr_net() as usize;
    let mut allowed = 0;
    for i in 0..SANDBOX_NET_MAX {
        if i >= nr_net {
            break;
        }
        let Some(rule) = sandbox_policy.net(i) else {
            return false;
        };
        if addr[0] & rule.mask(0).unwrap_or(0) == rule.addr(0).unwrap_or(0)
            && addr[1] & rule.mask(1).unwrap_or(0) == rule.addr(1).unwrap_or(0)
        {
            allowed |= rule.sandboxes().0;
        }
    }
    sandboxes.0 & !allowed == 0
}

fn peer_verdict(sandboxes: Sandboxes, family: u16, address: KernelAddr, addrlen: i32) -> Result {
    let mut addr = [0u8; 16];
    if family == AF_INET {
        // struct sockaddr_in: sin_addr at 4, 16 bytes in all.
        if addrlen < 16 {
            return Err(EACCES);
        }
        let sin = address.probe_read::<[u8; 16]>().ok_or(EACCES)?;
        addr[10] = 0xff;
        addr[11] = 0xff;
        addr[12..16].copy_from_slice(&sin[4..8]);
    } else if family == AF_INET6 {
        // struct sockaddr_in6: sin6_addr at 8, 28 bytes in all.
        if addrlen < 28 {
            return Err(EACCES);
        }
        let sin6 = address.probe_read::<[u8; 28]>().ok_or(EACCES)?;
        addr.copy_from_slice(&sin6[8..24]);
    } else {
        return Ok(());
    }
    let halves = [
        u64::from_ne_bytes([
            addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], addr[6], addr[7],
        ]),
        u64::from_ne_bytes([
            addr[8], addr[9], addr[10], addr[11], addr[12], addr[13], addr[14], addr[15],
        ]),
    ];
    if net_allowed(sandboxes, &halves) {
        Ok(())
    } else {
        Err(EACCES)
    }
}

fn read_family(address: KernelAddr, addrlen: i32) -> Result<u16> {
    if address == KernelAddr::new(0) || addrlen < 2 {
        return Err(EACCES);
    }
    let family = address.probe_read::<[u8; 2]>().ok_or(EACCES)?;
    Ok(u16::from_ne_bytes(family))
}

bpf_progs::lsm!(
    socket_connect,
    fn sandbox_connect(address: u64, addrlen: i32, prev: Result) -> Result {
        prev?;
        let Some(sandboxes) =
            Sandboxes::current().and_then(|s| s.within(sandbox_policy.net_enforced()))
        else {
            return Ok(());
        };
        let address = KernelAddr::new(address);
        let family = read_family(address, addrlen)?;
        peer_verdict(sandboxes, family, address, addrlen)
    }
);

bpf_progs::lsm!(
    socket_sendmsg,
    fn sandbox_sendmsg(
        sock: Option<Kptr<socket>>,
        msg: Option<Kptr<msghdr>>,
        prev: Result,
    ) -> Result {
        prev?;
        let sock = sock.ok_or(EACCES)?;
        let msg = msg.ok_or(EACCES)?;
        let address = msg.msg_name();
        if address == KernelAddr::new(0) {
            return Ok(());
        }
        let Some(sandboxes) =
            Sandboxes::current().and_then(|s| s.within(sandbox_policy.net_enforced()))
        else {
            return Ok(());
        };
        let addrlen = msg.msg_namelen();
        let mut family = read_family(address, addrlen)?;
        // IPv4 sends to an AF_UNSPEC address as to an AF_INET one.
        if family == AF_UNSPEC {
            if let Some(sk) = sock.sk() {
                if sk.__sk_common().skc_family() == AF_INET {
                    family = AF_INET;
                }
            }
        }
        peer_verdict(sandboxes, family, address, addrlen)
    }
);

// A raw or packet socket writes its own headers, past both hooks above.
bpf_progs::lsm!(
    socket_create,
    fn sandbox_socket_create(family: i32, r#type: i32, kern: i32, prev: Result) -> Result {
        prev?;
        if kern != 0 {
            return Ok(());
        }
        let inet = family == AF_INET as i32 || family == AF_INET6 as i32;
        if family != AF_PACKET && !(inet && r#type & SOCK_TYPE_MASK == SOCK_RAW) {
            return Ok(());
        }
        if Sandboxes::current()
            .and_then(|s| s.within(sandbox_policy.net_enforced()))
            .is_some()
        {
            Err(EACCES)
        } else {
            Ok(())
        }
    }
);

/// The first and the last bytes of a file name, all a pattern compares.
struct SandboxName {
    len: u32,
    tail_len: u32,
    head: [u8; SANDBOX_GLOB_MAX],
    tail: [u8; SANDBOX_GLOB_MAX],
}

fn read_name(dentry: Kptr<dentry>, name: &mut SandboxName) -> bool {
    let qstr = dentry.d_name();
    let bytes = qstr.name();
    let len = qstr.len();
    if len == 0 || len > NAME_MAX {
        return false;
    }
    let part_len = if len > SANDBOX_GLOB_MAX as u32 {
        SANDBOX_GLOB_MAX as u32
    } else {
        len
    };
    let tail = bytes.wrapping_add((len - part_len) as u64);
    if !bytes.probe_read_bytes(&mut name.head, part_len)
        || !tail.probe_read_bytes(&mut name.tail, part_len)
    {
        return false;
    }
    name.len = len;
    name.tail_len = part_len;
    true
}

fn byte_matches(pattern: u8, byte: u8) -> bool {
    pattern == b'?' || pattern == byte
}

fn name_matches(i: usize, name: &SandboxName) -> bool {
    let Some(rule) = sandbox_policy.fim(i) else {
        return true;
    };
    let prefix_len = rule.prefix_len() as u32;
    let suffix_len = rule.suffix_len() as u32;
    if prefix_len > SANDBOX_GLOB_MAX as u32 || suffix_len > SANDBOX_GLOB_MAX as u32 {
        return true;
    }
    let fits = if rule.wildcard() != 0 {
        name.len >= prefix_len + suffix_len
    } else {
        name.len == prefix_len
    };
    if !fits {
        return false;
    }
    for j in 0..SANDBOX_GLOB_MAX {
        if j as u32 >= prefix_len {
            break;
        }
        if !byte_matches(rule.prefix(j).unwrap_or(0), name.head[j]) {
            return false;
        }
    }
    let tail_at = name.tail_len.wrapping_sub(suffix_len);
    for j in 0..SANDBOX_GLOB_MAX {
        if j as u32 >= suffix_len {
            break;
        }
        let at = (tail_at.wrapping_add(j as u32) as usize) & (SANDBOX_GLOB_MAX - 1);
        if !byte_matches(rule.suffix(j).unwrap_or(0), name.tail[at]) {
            return false;
        }
    }
    true
}

// A BPF-to-BPF call, as the C __noinline: the rename hook runs it twice.
#[inline(never)]
fn check_name(sandboxes: Sandboxes, op: u8, dentry: Option<Kptr<dentry>>) -> Result {
    let Some(dentry) = dentry else {
        return Err(EACCES);
    };
    let mut name = SandboxName {
        len: 0,
        tail_len: 0,
        head: [0; SANDBOX_GLOB_MAX],
        tail: [0; SANDBOX_GLOB_MAX],
    };
    if !read_name(dentry, &mut name) {
        return Err(EACCES);
    }
    let nr_fim = sandbox_policy.nr_fim() as usize;
    for i in 0..SANDBOX_FIM_MAX {
        if i >= nr_fim {
            break;
        }
        let Some(rule) = sandbox_policy.fim(i) else {
            return Err(EACCES);
        };
        if rule.sandboxes().within(sandboxes).is_some()
            && rule.ops() & op != 0
            && name_matches(i, &name)
        {
            return Err(EACCES);
        }
    }
    Ok(())
}

fn name_verdict(op: u8, dentry: Option<Kptr<dentry>>) -> Result {
    Sandboxes::current().map_or(Ok(()), |sandboxes| check_name(sandboxes, op, dentry))
}

bpf_progs::lsm!(
    inode_create,
    fn sandbox_create(dentry: Option<Kptr<dentry>>, prev: Result) -> Result {
        prev?;
        name_verdict(SANDBOX_FIM_CREATE, dentry)
    }
);

bpf_progs::lsm!(
    inode_mkdir,
    fn sandbox_mkdir(dentry: Option<Kptr<dentry>>, prev: Result) -> Result {
        prev?;
        name_verdict(SANDBOX_FIM_CREATE, dentry)
    }
);

bpf_progs::lsm!(
    inode_symlink,
    fn sandbox_symlink(dentry: Option<Kptr<dentry>>, prev: Result) -> Result {
        prev?;
        name_verdict(SANDBOX_FIM_CREATE, dentry)
    }
);

bpf_progs::lsm!(
    inode_mknod,
    fn sandbox_mknod(dentry: Option<Kptr<dentry>>, prev: Result) -> Result {
        prev?;
        name_verdict(SANDBOX_FIM_CREATE, dentry)
    }
);

bpf_progs::lsm!(
    inode_link,
    fn sandbox_link(new_dentry: Option<Kptr<dentry>>, prev: Result) -> Result {
        prev?;
        name_verdict(SANDBOX_FIM_CREATE, new_dentry)
    }
);

bpf_progs::lsm!(
    inode_rename,
    fn sandbox_rename(
        old_dentry: Option<Kptr<dentry>>,
        new_dentry: Option<Kptr<dentry>>,
        prev: Result,
    ) -> Result {
        prev?;
        let Some(sandboxes) = Sandboxes::current() else {
            return Ok(());
        };
        check_name(sandboxes, SANDBOX_FIM_RENAME, old_dentry)?;
        check_name(sandboxes, SANDBOX_FIM_RENAME, new_dentry)
    }
);

bpf_progs::lsm!(
    file_open,
    fn sandbox_open(file: Option<Kptr<file>>, prev: Result) -> Result {
        prev?;
        let file = file.ok_or(EACCES)?;
        if file.f_mode() & FMODE_WRITE == 0 {
            return Ok(());
        }
        name_verdict(SANDBOX_FIM_WRITE, file.f_path().dentry())
    }
);

bpf_progs::lsm!(
    inode_setattr,
    fn sandbox_truncate(
        dentry: Option<Kptr<dentry>>,
        attr: Option<Kptr<iattr>>,
        prev: Result,
    ) -> Result {
        prev?;
        let attr = attr.ok_or(EACCES)?;
        if attr.ia_valid() & ATTR_SIZE == 0 {
            return Ok(());
        }
        name_verdict(SANDBOX_FIM_WRITE, dentry)
    }
);

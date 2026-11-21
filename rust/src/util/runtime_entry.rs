// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The runtime entry binding. After the bootstrap mounts the final
//! runtime mapping, it records the mapping's device number, its disk
//! sequence and the inodes of the regular executables of its usr/bin,
//! usr/bin/shirudo first, in `shirudo_rt_ent`: a one-slot map that the
//! BPF programs only read. Exec of one of those inodes is what grants a
//! fresh full task role. Only the bootstrap may open the map writable,
//! and it freezes the map after the one installation; later commands
//! check that the binding still names the runtime mounted.

use core::ffi::{CStr, c_int};
use std::ffi::{CString, OsStr};
use std::fs::{File, OpenOptions};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use crate::errno::{E2BIG, EEXIST, EKEYREJECTED, last_errno};
use crate::sys::libc::{
    AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW, O_DIRECTORY, O_NOFOLLOW, O_PATH, O_RDONLY, Statvfs, Zeroed,
    fstatvfs, ioctl,
};
use crate::util::bpf_sys::{self, BPF_ANY, BPF_F_RDONLY};
use crate::util::dm_verity::minor;
use crate::util::image_guards::{GUARD_MAPS, GUARD_RUNTIME_ENTRY, guard_map_check};
use crate::util::io::{DirStream, errno_of, kernel_dev, open_beneath_same_mount};

/// `struct shirudo_runtime_entry`, as the BPF programs lay it out.
pub(crate) use crate::skel::bpf2::ShirudoRuntimeEntry as RuntimeEntry;

/// `SHIRUDO_RUNTIME_ENTRY_VERSION`.
pub(crate) const VERSION: u32 = 2;
/// `SHIRUDO_RUNTIME_ENTRY_MAX`: the executables one binding holds.
pub(crate) const MAX: usize = 16;

const _: () = assert!(size_of::<RuntimeEntry>() == 24 + 8 * MAX);

const ST_RDONLY: u64 = 1;
const ST_NOSUID: u64 = 2;
const ST_NODEV: u64 = 4;
const ST_NOEXEC: u64 = 8;
/// _IOR(0x12, 128, __u64).
const BLKGETDISKSEQ: core::ffi::c_ulong = 0x8008_1280;

/// Whether two bindings are the same, field for field.
pub(crate) fn same(a: &RuntimeEntry, b: &RuntimeEntry) -> bool {
    a.version == b.version
        && a.size == b.size
        && a.diskseq == b.diskseq
        && a.dev == b.dev
        && a.count == b.count
        && a.inodes == b.inodes
}

/// Whether `entry` is a well-formed binding of the mapping `dev` with
/// disk sequence `diskseq`, as shirudo_runtime_entry_matches() checks it
/// in the BPF programs.
pub(crate) fn matches(entry: &RuntimeEntry, dev: u32, diskseq: u64) -> bool {
    entry.version == VERSION
        && entry.size as usize == size_of::<RuntimeEntry>()
        && entry.count != 0
        && entry.count as usize <= MAX
        && entry.inodes[0] != 0
        && entry.dev != 0
        && entry.dev == dev
        && entry.diskseq != 0
        && entry.diskseq == diskseq
}

/// Whether `entry` binds `inode`, as shirudo_runtime_entry_binds().
#[cfg(feature = "test-helpers")]
pub(crate) fn binds(entry: &RuntimeEntry, inode: u64) -> bool {
    let count = (entry.count as usize).min(MAX);
    entry.inodes[..count].contains(&inode)
}

/// Whether exec of `inode` on the mapping `dev` with `diskseq` grants the
/// full task role, as shirudo_runtime_may_exec() decides in the BPF
/// programs: one of the bound executables does, and any file of the
/// same bound runtime does for a task that holds the role already.
#[cfg(feature = "test-helpers")]
pub(crate) fn may_exec(
    entry: Option<&RuntimeEntry>,
    inode: u64,
    dev: u32,
    diskseq: u64,
    trusted: bool,
    current_dev: u32,
) -> bool {
    inode != 0
        && entry.is_some_and(|e| {
            matches(e, dev, diskseq) && (binds(e, inode) || (trusted && current_dev == dev))
        })
}

/// `libc::stat` of `name` under `dir`, with the AT_* `flags`: -errno.
fn stat_at(dir: BorrowedFd<'_>, name: &CStr, flags: c_int) -> Result<libc::stat, c_int> {
    // SAFETY: all bits zero is a value of the structure.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: the caller's fd and C string, and room for the status.
    if unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, flags) } != 0 {
        return Err(last_errno());
    }
    Ok(st)
}

/// Whether `st` is a regular executable file with an inode on `device`.
fn executable_on(st: &libc::stat, device: u64) -> bool {
    st.st_mode & libc::S_IFMT == libc::S_IFREG
        && st.st_mode & 0o111 != 0
        && st.st_dev == device
        && st.st_ino != 0
}

/// Adds the other executables of the image's usr/bin to `entry`, by
/// inode, in order after the entry. Anything that is not a regular
/// executable file of the mapping itself is not bound: a symlink, a
/// directory or another device's file grants nothing.
fn runtime_tools(root: BorrowedFd<'_>, device: u64, entry: &mut RuntimeEntry) -> Result<(), c_int> {
    let dir = open_beneath_same_mount(root.as_raw_fd(), c"usr/bin", O_RDONLY | O_DIRECTORY)?;
    let mut stream = DirStream::open_at(dir.as_fd())?;
    while let Some(name) = stream.next_name()? {
        if matches!(name.as_slice(), b"." | b".." | b"shirudo") {
            continue;
        }
        let name = CString::new(name).map_err(|_| -EKEYREJECTED)?;
        let st = stat_at(dir.as_fd(), &name, AT_SYMLINK_NOFOLLOW)?;
        if !executable_on(&st, device) {
            continue;
        }
        let count = entry.count as usize;
        if count == MAX {
            return Err(-E2BIG);
        }
        entry.inodes[count] = st.st_ino;
        entry.count += 1;
    }
    let count = entry.count as usize;
    entry.inodes[1..count].sort_unstable();
    Ok(())
}

/// The binding of the runtime mounted at `root`, the mapping `device`
/// with disk sequence `diskseq`: its usr/bin/shirudo, then the other
/// executables of its usr/bin. -EKEYREJECTED for an entry that is not a
/// regular executable of the mapping, or -errno.
pub(crate) fn worker_open(
    root: BorrowedFd<'_>,
    device: u64,
    diskseq: u64,
) -> Result<RuntimeEntry, c_int> {
    if diskseq == 0 {
        return Err(-EKEYREJECTED);
    }
    let fd = open_beneath_same_mount(root.as_raw_fd(), c"usr/bin/shirudo", O_PATH)?;
    let st = stat_at(fd.as_fd(), c"", AT_EMPTY_PATH)?;
    drop(fd);
    if !executable_on(&st, device) {
        return Err(-EKEYREJECTED);
    }
    let mut entry = RuntimeEntry::zeroed();
    entry.version = VERSION;
    entry.size = size_of::<RuntimeEntry>() as u32;
    entry.diskseq = diskseq;
    entry.inodes[0] = st.st_ino;
    entry.count = 1;
    entry.dev = kernel_dev(device);
    runtime_tools(root, device, &mut entry)?;
    Ok(entry)
}

/// The one-slot map a binding goes into.
pub(crate) trait EntryMap {
    /// The binding the map holds, or -errno.
    fn lookup(&self) -> Result<RuntimeEntry, c_int>;
    /// Stores `entry`, or -errno.
    fn update(&self, entry: &RuntimeEntry) -> Result<(), c_int>;
    /// Freezes the map against writes from userspace, or -errno.
    fn freeze(&self) -> Result<(), c_int>;
}

impl EntryMap for OwnedFd {
    fn lookup(&self) -> Result<RuntimeEntry, c_int> {
        let mut entry = RuntimeEntry::zeroed();
        // SAFETY: the map, its key and room for its value, checked to be
        // of these sizes when it was opened.
        let ret = unsafe {
            bpf_sys::bpf_map_lookup_elem(
                self.as_raw_fd(),
                (&raw const ZERO).cast(),
                (&raw mut entry).cast(),
            )
        };
        if ret != 0 { Err(ret) } else { Ok(entry) }
    }

    fn update(&self, entry: &RuntimeEntry) -> Result<(), c_int> {
        // SAFETY: the map, its key and a value, checked to be of these
        // sizes when it was opened.
        let ret = unsafe {
            bpf_sys::bpf_map_update_elem(
                self.as_raw_fd(),
                (&raw const ZERO).cast(),
                (&raw const *entry).cast(),
                BPF_ANY,
            )
        };
        if ret != 0 { Err(ret) } else { Ok(()) }
    }

    fn freeze(&self) -> Result<(), c_int> {
        match bpf_sys::bpf_map_freeze(self.as_raw_fd()) {
            0 => Ok(()),
            err => Err(err),
        }
    }
}

/// The map's one key.
static ZERO: u32 = 0;

/// Installs `entry` into the empty `map` and freezes it: -EKEYREJECTED
/// for a malformed binding or one that does not read back, -EEXIST for a
/// map that holds one already, or -errno. Only the authenticated
/// bootstrap can open the map writable.
pub(crate) fn install(map: &impl EntryMap, entry: &RuntimeEntry) -> Result<(), c_int> {
    if !matches(entry, entry.dev, entry.diskseq) {
        return Err(-EKEYREJECTED);
    }
    if !same(&map.lookup()?, &RuntimeEntry::zeroed()) {
        return Err(-EEXIST);
    }
    map.update(entry)?;
    map.freeze()?;
    if same(entry, &map.lookup()?) {
        Ok(())
    } else {
        Err(-EKEYREJECTED)
    }
}

/// The pinned runtime entry map, writable or read-only, checked to be the
/// one bpf2 defines: -EPROTO for another, or -errno.
fn pinned_map(writable: bool) -> Result<OwnedFd, c_int> {
    let expected = &GUARD_MAPS[GUARD_RUNTIME_ENTRY];
    let flags = if writable { 0 } else { BPF_F_RDONLY };
    let fd = bpf_sys::obj_get_flags(expected.pin, flags)?;
    guard_map_check(fd.as_fd(), expected)?;
    Ok(fd)
}

/// The binding of the runtime mounted at `mountpoint`, which must be the
/// mapping `device` when given: a read-only, nosuid and nodev mount that
/// may execute, of a dm device with a disk sequence. -EKEYREJECTED for
/// another, or -errno.
fn runtime_entry_open(mountpoint: &CStr, device: Option<u64>) -> Result<RuntimeEntry, c_int> {
    let root: OwnedFd = OpenOptions::new()
        .read(true)
        .custom_flags(O_PATH | O_DIRECTORY | O_NOFOLLOW)
        .open(Path::new(OsStr::from_bytes(mountpoint.to_bytes())))
        .map_err(|e| errno_of(&e))?
        .into();
    let st = stat_at(root.as_fd(), c"", AT_EMPTY_PATH)?;
    let mut fs = Statvfs::zeroed();
    // SAFETY: the open root and room for its filesystem's state.
    if unsafe { fstatvfs(root.as_raw_fd(), &mut fs) } != 0 {
        return Err(last_errno());
    }
    let required = ST_RDONLY | ST_NOSUID | ST_NODEV;
    if device.is_some_and(|d| d != st.st_dev) || fs.f_flag & (required | ST_NOEXEC) != required {
        return Err(-EKEYREJECTED);
    }
    let device = st.st_dev;
    let block = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(format!("/dev/dm-{}", minor(device)))
        .map_err(|e| errno_of(&e))?;
    let meta = File::metadata(&block).map_err(|e| errno_of(&e))?;
    let mut diskseq = 0u64;
    // SAFETY: the open block device and room for its sequence number.
    if unsafe { ioctl(block.as_raw_fd(), BLKGETDISKSEQ, &mut diskseq) } != 0 {
        return Err(last_errno());
    }
    drop(block);
    if !meta.file_type().is_block_device() || meta.rdev() != device || diskseq == 0 {
        return Err(-EKEYREJECTED);
    }
    worker_open(root.as_fd(), device, diskseq)
}

/// Binds the runtime the bootstrap just mounted at `mountpoint`, the
/// mapping `device`, into the empty runtime entry map, which it freezes.
pub(crate) fn bind(mountpoint: &CStr, device: u64) -> Result<(), c_int> {
    let entry = runtime_entry_open(mountpoint, Some(device))?;
    install(&pinned_map(true)?, &entry)
}

/// Whether the runtime entry map binds the runtime mounted at
/// `mountpoint`: -EKEYREJECTED when it binds another or none, or -errno.
pub(crate) fn check(mountpoint: &CStr) -> Result<(), c_int> {
    let expected = runtime_entry_open(mountpoint, None)?;
    let observed = pinned_map(false)?.lookup()?;
    if same(&expected, &observed) {
        Ok(())
    } else {
        Err(-EKEYREJECTED)
    }
}

// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! test-runtime-entry: the runtime entry binding, for t0063.
//!
//!   test-runtime-entry policy
//!   test-runtime-entry install
//!   test-runtime-entry lookup [wrong-device]
//!
//! policy checks which exec the binding grants the full task role,
//! install installs a binding into a map that counts its calls and fails
//! them on request, and lookup prints the binding of the runtime the
//! working directory holds: "ret=<ret> inode=<inode> count=<count>". With
//! wrong-device, the runtime is looked for on another device.

use core::cell::Cell;
use core::ffi::{CStr, c_int};
use std::fs::OpenOptions;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use super::{helper_main, out};
use crate::errno::{EEXIST, EIO, EKEYREJECTED, EPERM};
use crate::sys::libc::{O_DIRECTORY, O_PATH};
use crate::util::runtime_entry::{
    EntryMap, MAX, RuntimeEntry, VERSION, install, matches, may_exec, same, worker_open,
};

helper_main!(shirudo_helper_test_runtime_entry, run);

fn record() -> RuntimeEntry {
    let mut entry = RuntimeEntry::zeroed();
    entry.version = VERSION;
    entry.size = size_of::<RuntimeEntry>() as u32;
    entry.diskseq = 99;
    entry.dev = 7;
    entry.count = 2;
    entry.inodes[0] = 101;
    entry.inodes[1] = 103;
    entry
}

fn policy() {
    let entry = record();
    let empty = RuntimeEntry::zeroed();

    assert_eq!(size_of::<RuntimeEntry>(), 24 + 8 * MAX);
    assert!(may_exec(Some(&entry), 101, 7, 99, false, 0));
    // A tool of the image's usr/bin, bound beside the entry.
    assert!(may_exec(Some(&entry), 103, 7, 99, false, 0));
    assert!(!may_exec(Some(&entry), 103, 7, 100, false, 0));
    assert!(!may_exec(Some(&entry), 102, 7, 99, false, 0));
    assert!(!may_exec(Some(&entry), 101, 8, 99, false, 0));
    assert!(!may_exec(Some(&entry), 101, 7, 100, false, 0));
    assert!(!may_exec(Some(&entry), 0, 7, 99, true, 7));
    assert!(!may_exec(None, 101, 7, 99, true, 7));
    assert!(!may_exec(Some(&empty), 101, 7, 99, true, 7));
    assert!(may_exec(Some(&entry), 102, 7, 99, true, 7));
    assert!(!may_exec(Some(&entry), 102, 7, 99, true, 8));
    assert!(!may_exec(Some(&entry), 102, 7, 100, true, 7));
    assert!(may_exec(Some(&entry), 101, 7, 99, true, 8));
    let bad = |change: fn(&mut RuntimeEntry), dev: u32, diskseq: u64| {
        let mut bad = entry;
        change(&mut bad);
        assert!(!matches(&bad, dev, diskseq));
    };
    bad(|e| e.version += 1, 7, 99);
    bad(|e| e.size -= 1, 7, 99);
    bad(|e| e.count = 0, 7, 99);
    bad(|e| e.count = MAX as u32 + 1, 7, 99);
    bad(|e| e.inodes[0] = 0, 7, 99);
    bad(|e| e.diskseq = 0, 7, 0);
    bad(|e| e.dev = 0, 0, 99);
}

/// A map that counts the calls install() makes and fails the one asked.
#[derive(Default)]
struct Counted {
    stored: Cell<Option<RuntimeEntry>>,
    lookups: Cell<u32>,
    writes: Cell<u32>,
    freezes: Cell<u32>,
    lookup_error: c_int,
    write_error: c_int,
    freeze_error: c_int,
    corrupt_readback: bool,
}

impl Counted {
    fn stored(&self) -> RuntimeEntry {
        self.stored.get().unwrap_or_else(RuntimeEntry::zeroed)
    }
}

impl EntryMap for Counted {
    fn lookup(&self) -> Result<RuntimeEntry, c_int> {
        self.lookups.set(self.lookups.get() + 1);
        if self.lookup_error != 0 {
            return Err(-self.lookup_error);
        }
        let mut entry = self.stored();
        if self.corrupt_readback && self.lookups.get() == 2 {
            entry.inodes[0] += 1;
        }
        Ok(entry)
    }

    fn update(&self, entry: &RuntimeEntry) -> Result<(), c_int> {
        assert!(self.lookups.get() == 1 && self.freezes.get() == 0);
        self.writes.set(self.writes.get() + 1);
        if self.write_error != 0 {
            return Err(-self.write_error);
        }
        self.stored.set(Some(*entry));
        Ok(())
    }

    fn freeze(&self) -> Result<(), c_int> {
        assert_eq!(self.writes.get(), 1);
        self.freezes.set(self.freezes.get() + 1);
        if self.freeze_error != 0 {
            return Err(-self.freeze_error);
        }
        Ok(())
    }
}

fn counts(map: &Counted) -> (u32, u32, u32) {
    (map.lookups.get(), map.writes.get(), map.freezes.get())
}

fn installation() {
    let entry = record();

    let map = Counted::default();
    assert_eq!(install(&map, &RuntimeEntry::zeroed()), Err(-EKEYREJECTED));
    assert_eq!(counts(&map), (0, 0, 0));
    assert_eq!(install(&map, &entry), Ok(()));
    assert_eq!(counts(&map), (2, 1, 1));
    assert!(same(&map.stored(), &entry));
    assert_eq!(install(&map, &entry), Err(-EEXIST));
    assert_eq!((map.writes.get(), map.freezes.get()), (1, 1));

    let mut occupied = RuntimeEntry::zeroed();
    occupied.size = 32;
    let map = Counted {
        stored: Cell::new(Some(occupied)),
        ..Counted::default()
    };
    assert_eq!(install(&map, &entry), Err(-EEXIST));
    assert_eq!((map.writes.get(), map.freezes.get()), (0, 0));

    let map = Counted {
        lookup_error: EIO,
        ..Counted::default()
    };
    assert_eq!(install(&map, &entry), Err(-EIO));
    assert_eq!((map.writes.get(), map.freezes.get()), (0, 0));

    let map = Counted {
        write_error: EPERM,
        ..Counted::default()
    };
    assert_eq!(install(&map, &entry), Err(-EPERM));
    assert_eq!((map.writes.get(), map.freezes.get()), (1, 0));

    let map = Counted {
        freeze_error: EIO,
        ..Counted::default()
    };
    assert_eq!(install(&map, &entry), Err(-EIO));
    assert_eq!((map.writes.get(), map.freezes.get()), (1, 1));
    assert_eq!(install(&map, &entry), Err(-EEXIST));

    let map = Counted {
        corrupt_readback: true,
        ..Counted::default()
    };
    assert_eq!(install(&map, &entry), Err(-EKEYREJECTED));
}

/// The binding of the runtime in the working directory, printed.
fn lookup(wrong_device: bool) -> c_int {
    let Ok(root) = OpenOptions::new()
        .read(true)
        .custom_flags(O_PATH | O_DIRECTORY)
        .open(".")
    else {
        return 2;
    };
    let Ok(meta) = root.metadata() else {
        return 2;
    };
    let root = OwnedFd::from(root);
    let (ret, entry) = match worker_open(root.as_fd(), meta.dev() + u64::from(wrong_device), 99) {
        Ok(entry) => (0, entry),
        Err(err) => (err, RuntimeEntry::zeroed()),
    };
    out(&format!(
        "ret={ret} inode={} count={}\n",
        entry.inodes[0], entry.count
    ));
    c_int::from(ret != 0)
}

fn run(args: &[&CStr]) -> c_int {
    let args: Vec<&[u8]> = args.iter().map(|a| a.to_bytes()).collect();
    match args.as_slice() {
        [_, b"policy"] => {
            policy();
            0
        }
        [_, b"install"] => {
            installation();
            0
        }
        [_, b"lookup"] => lookup(false),
        [_, b"lookup", _] => lookup(true),
        _ => 2,
    }
}

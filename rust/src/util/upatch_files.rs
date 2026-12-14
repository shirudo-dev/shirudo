// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Whether the files a loaded upatch labels or probes still carry its
//! label or its probes.

use core::ffi::c_int;
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use crate::errno::{EINVAL, ENAMETOOLONG, ENODATA, ENOENT, ENOTDIR, EOPNOTSUPP};
use crate::sys::libc::{O_NOCTTY, O_NONBLOCK, errno, getxattr, lgetxattr};
use crate::text::name_glob_match;
use crate::util::elf_target;
use crate::util::io::dir_names_at;
use crate::util::paths::XATTR_POLICY;
use crate::util::upatch::{
    POLICY_LABEL_ENTRY, POLICY_LABEL_HEADER, POLICY_NAME_MAX, ProgSpec, kind_has_uprobe_target,
    policy_path_pattern, policy_path_valid,
};
use crate::util::upatch_resolve::{XATTR_PROBED, pin_path};

/// The file the probes of a program are in, as stat() names it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Probed {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

/// The size of one [`Probed`] in the record.
pub(crate) const PROBED_LEN: usize = 16;

impl Probed {
    /// The record of `files`, in their order, as the pin directory holds
    /// it.
    pub(crate) fn encode(files: &[Probed]) -> Vec<u8> {
        files
            .iter()
            .flat_map(|p| [p.dev.to_ne_bytes(), p.ino.to_ne_bytes()])
            .flatten()
            .collect()
    }
}

/// What a load recorded on the pin directory of `name`: the file of each
/// program with a uprobe target, in program order, at most `max` of them.
/// None recorded is an empty list; -EINVAL for a value that is no such
/// list, or the -errno of the read.
pub(crate) fn pin_probed(name: &[u8], max: usize) -> Result<Vec<Probed>, c_int> {
    let dir = pin_path(name, &[]).map_err(|_| -ENAMETOOLONG)?;
    let mut raw = vec![0u8; max.checked_mul(PROBED_LEN).ok_or(-EINVAL)?];
    // SAFETY: two C strings and room for `raw.len()` bytes.
    let n = unsafe {
        getxattr(
            dir.as_ptr(),
            XATTR_PROBED.as_ptr(),
            raw.as_mut_ptr().cast(),
            raw.len(),
        )
    };
    if n < 0 {
        let err = errno();
        return if err == ENODATA {
            Ok(Vec::new())
        } else {
            Err(-err)
        };
    }
    let n = n as usize;
    if !n.is_multiple_of(PROBED_LEN) {
        return Err(-EINVAL);
    }
    Ok(raw[..n]
        .as_chunks::<PROBED_LEN>()
        .0
        .iter()
        .map(|r| Probed {
            dev: u64::from_ne_bytes(r[..8].try_into().unwrap_or_default()),
            ino: u64::from_ne_bytes(r[8..].try_into().unwrap_or_default()),
        })
        .collect())
}

/// What a loaded upatch probes and labels, from its verified archive.
pub(crate) struct Files<'a> {
    pub(crate) specs: &'a [ProgSpec],
    /// As [`pin_probed`] reads them.
    pub(crate) probed: &'a [Probed],
    /// The signed policy labels, if any.
    pub(crate) labels: Option<&'a [u8]>,
}

/// A path and why it runs without the upatch. A non-zero return ends the
/// walk, which returns it.
pub(crate) type Uncovered<'a> = &'a mut dyn FnMut(&[u8], &[u8]) -> c_int;

fn no_file(err: c_int) -> bool {
    err == ENOENT || err == ENOTDIR
}

fn os(path: &[u8]) -> &OsStr {
    OsStr::from_bytes(path)
}

fn uprobe_path(spec: &ProgSpec) -> &[u8] {
    let end = spec
        .uprobe_path
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(spec.uprobe_path.len());
    &spec.uprobe_path[..end]
}

/// Whether the file at the path of `spec` is the build `spec` was made
/// for: false when it is another or no build ID can be read from it, or
/// the positive errno of its open. Read, never mapped, as
/// [`elf_target::build_id`] reads it.
fn build_matches(spec: &ProgSpec) -> Result<bool, c_int> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK | O_NOCTTY)
        .open(os(uprobe_path(spec)))
        .map_err(|e| e.raw_os_error().unwrap_or(EINVAL))?;
    let regular = file.metadata().is_ok_and(|st| st.is_file());
    let want = spec
        .build_id
        .get(..spec.build_id_len as usize)
        .unwrap_or_default();
    Ok(regular && elf_target::build_id(&file).is_ok_and(|id| id[..] == *want))
}

/// Why the file at the path of `spec` runs without the probes `file`
/// recorded, None when it has them or is not there, or the positive
/// errno when it cannot be checked. The probes are in the inode the load
/// found, at the offsets of its build: another inode at the path has
/// none, and other bytes in that inode have them where that build had
/// its functions.
fn probed_changed(spec: &ProgSpec, file: &Probed) -> Result<Option<&'static [u8]>, c_int> {
    let st = match fs::metadata(os(uprobe_path(spec))) {
        Ok(st) => st,
        Err(e) => {
            let err = e.raw_os_error().unwrap_or(EINVAL);
            return if no_file(err) { Ok(None) } else { Err(err) };
        }
    };
    let same_build = if st.is_file() {
        match build_matches(spec) {
            Ok(same) => same,
            Err(err) if no_file(err) => return Ok(None),
            Err(err) => return Err(err),
        }
    } else {
        false
    };
    Ok(if st.dev() != file.dev || st.ino() != file.ino {
        Some(if same_build {
            b"replaced by a copy of the same build"
        } else {
            b"replaced by another build"
        })
    } else if !same_build {
        Some(b"rewritten in place")
    } else {
        None
    })
}

/// The uprobe programs of `specs` with the file each recorded, or
/// -ENODATA when `probed` holds fewer files than there are programs.
fn uprobe_specs<'a>(
    specs: &'a [ProgSpec],
    probed: &'a [Probed],
) -> impl Iterator<Item = Result<(usize, &'a ProgSpec, &'a Probed), c_int>> {
    let mut seen = probed.iter();
    specs
        .iter()
        .enumerate()
        .filter(|(_, s)| kind_has_uprobe_target(s.kind))
        .map(move |(i, s)| seen.next().map(|p| (i, s, p)).ok_or(-ENODATA))
}

fn path_of_earlier_spec(specs: &[ProgSpec], i: usize) -> bool {
    let path = uprobe_path(&specs[i]);
    specs[..i]
        .iter()
        .any(|s| kind_has_uprobe_target(s.kind) && uprobe_path(s) == path)
}

fn each_probed_changed(files: &Files<'_>, cb: Uncovered<'_>) -> c_int {
    for item in uprobe_specs(files.specs, files.probed) {
        let (i, spec, file) = match item {
            Ok(item) => item,
            Err(err) => return err,
        };
        if path_of_earlier_spec(files.specs, i) {
            continue;
        }
        let ret = match probed_changed(spec, file) {
            Ok(Some(why)) => cb(uprobe_path(spec), why),
            Ok(None) => 0,
            Err(err) => -err,
        };
        if ret != 0 {
            return ret;
        }
    }
    0
}

/// Whether [`each_probed_changed`] reports `path`: the inode that took
/// the place of a probed one has no label either, and one line says so.
fn reported_as_probed(files: &Files<'_>, path: &[u8]) -> bool {
    uprobe_specs(files.specs, files.probed)
        .map_while(Result::ok)
        .find(|(_, spec, _)| uprobe_path(spec) == path)
        .is_some_and(|(_, spec, file)| matches!(probed_changed(spec, file), Ok(Some(_))))
}

/// Whether the file at `path` lacks `bit`: false when it has it or is not
/// there, or the positive errno of the read.
fn label_missing(path: &[u8], bit: u64, follow: bool) -> Result<bool, c_int> {
    let Ok(path) = CString::new(path) else {
        return Err(EINVAL);
    };
    let mut label = 0u64;
    let get = if follow { getxattr } else { lgetxattr };
    // SAFETY: two C strings and room for the label.
    let n = unsafe {
        get(
            path.as_ptr(),
            XATTR_POLICY.as_ptr(),
            (&raw mut label).cast(),
            size_of::<u64>(),
        )
    };
    if n < 0 {
        let err = errno();
        if no_file(err) {
            return Ok(false);
        }
        if err != ENODATA && err != EOPNOTSUPP {
            return Err(err);
        }
    }
    Ok(n != size_of::<u64>() as isize || label & bit == 0)
}

fn label_one(files: &Files<'_>, cb: Uncovered<'_>, path: &[u8], bit: u64, follow: bool) -> c_int {
    match label_missing(path, bit, follow) {
        Ok(true) if !reported_as_probed(files, path) => cb(path, b"no policy label"),
        Ok(_) => 0,
        Err(err) => -err,
    }
}

/// As a load labels them: the regular files of the directory itself.
fn label_pattern(
    files: &Files<'_>,
    cb: Uncovered<'_>,
    path: &[u8],
    pattern: &[u8],
    bit: u64,
) -> c_int {
    // The directory with its '/', which a pattern in the root keeps.
    let dir_path = &path[..path.len() - pattern.len()];
    let dir = match File::open(os(dir_path)) {
        Ok(dir) => dir,
        Err(e) => {
            let err = e.raw_os_error().unwrap_or(EINVAL);
            return if no_file(err) { 0 } else { -err };
        }
    };
    let names = match dir_names_at(dir.as_fd(), |name| name_glob_match(pattern, name)) {
        Ok(names) => names,
        Err(err) => return err,
    };
    for name in names {
        let file = [dir_path, &name].concat();
        let regular = fs::symlink_metadata(os(&file)).is_ok_and(|st| st.is_file());
        if !regular {
            continue;
        }
        let ret = label_one(files, cb, &file, bit, false);
        if ret != 0 {
            return ret;
        }
    }
    0
}

fn each_label_missing(files: &Files<'_>, cb: Uncovered<'_>) -> c_int {
    let Some(labels) = files.labels else {
        return 0;
    };
    let Some(header) = labels.get(..POLICY_LABEL_HEADER) else {
        return -EINVAL;
    };
    let count = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    if count
        .checked_mul(POLICY_LABEL_ENTRY)
        .and_then(|n| n.checked_add(POLICY_LABEL_HEADER))
        != Some(labels.len())
    {
        return -EINVAL;
    }
    for e in labels[POLICY_LABEL_HEADER..]
        .as_chunks::<POLICY_LABEL_ENTRY>()
        .0
    {
        let bit = u64::from_le_bytes(e[..8].try_into().unwrap_or_default());
        let raw = &e[8 + POLICY_NAME_MAX..];
        let path = &raw[..raw.iter().position(|&b| b == 0).unwrap_or(raw.len())];
        if path.len() == raw.len() || !policy_path_valid(path) {
            return -EINVAL;
        }
        let ret = match policy_path_pattern(path) {
            Some(pattern) => label_pattern(files, cb, path, pattern, bit),
            None => label_one(files, cb, path, bit, true),
        };
        if ret != 0 {
            return ret;
        }
    }
    0
}

/// Calls `cb` for each file that runs without the upatch, once a path,
/// with why: one a uprobe program names that is not the inode probed or
/// no longer the build the program was made for, and one a label names,
/// or a regular file a label's pattern matches, without the bit of its
/// entry. A path that names no file is none: nothing runs from it. Both
/// walks run, and the first to fail gives the result: -ENODATA when
/// `probed` holds fewer files than the specs have uprobe programs,
/// -EINVAL for labels that do not parse, or the -errno of a path that
/// cannot be looked at; a positive return of `cb` ends the walks.
pub(crate) fn each_uncovered(files: &Files<'_>, cb: Uncovered<'_>) -> c_int {
    let probed = each_probed_changed(files, cb);
    if probed > 0 {
        return probed;
    }
    let labels = each_label_missing(files, cb);
    if labels > 0 || probed == 0 {
        labels
    } else {
        probed
    }
}

#[cfg(test)]
mod tests;

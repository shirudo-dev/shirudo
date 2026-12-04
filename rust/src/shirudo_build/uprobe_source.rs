// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The file the builder reads for the binary a uprobe section names:
//! `--uprobe-file <path>=<file>`, else `<path>` inside `--sysroot`, else
//! `<path>`.

use core::cell::Cell;
use core::ffi::c_int;
use std::ffi::{CString, OsStr};
use std::fs::OpenOptions;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;

use super::{PATH_MAX, error, info};
use crate::errno::{EINVAL, ENAMETOOLONG, ENOENT};
use crate::sys::libc::{O_DIRECTORY, O_PATH};
use crate::util::io::{errno_of, open_in_root};
use crate::util::upatch::UPROBE_PATH_MAX;

/// As many `--uprobe-file` as one build takes.
const UPROBE_FILES_MAX: usize = 64;

/// One `--uprobe-file <path>=<file>`: `file` is read for the target
/// `path`.
struct UprobeFile {
    target: Vec<u8>,
    file: Vec<u8>,
    used: Cell<bool>,
}

/// `--sysroot`: the directory, resolved, and a descriptor of it.
struct Sysroot {
    path: Vec<u8>,
    fd: OwnedFd,
}

/// `--sysroot` and `--uprobe-file` of one build; a file wins over the
/// sysroot. With `one_upatch`, the packager refuses a file no section of
/// the upatch reads before it writes the upatch.
#[derive(Default)]
pub(crate) struct UprobeSource {
    sysroot: Option<Sysroot>,
    files: Vec<UprobeFile>,
    pub(crate) one_upatch: bool,
}

/// The file to read for one target, and the name messages give it.
pub(crate) struct UprobeRead {
    /// The file inside the sysroot, open while `path` names it.
    _fd: Option<OwnedFd>,
    pub(crate) path: Vec<u8>,
    pub(crate) shown: Vec<u8>,
}

fn lossy(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

fn realpath(p: &[u8]) -> Result<Vec<u8>, c_int> {
    std::fs::canonicalize(OsStr::from_bytes(p))
        .map(|r| r.into_os_string().into_vec())
        .map_err(|e| errno_of(&e))
}

impl UprobeSource {
    /// Whether a `--sysroot` or a `--uprobe-file` was given.
    pub(crate) fn is_set(&self) -> bool {
        self.sysroot.is_some() || !self.files.is_empty()
    }

    /// One `--uprobe-file` value: Err(None) for a usage error, or the
    /// error of a file that is no regular file.
    pub(crate) fn add_file(&mut self, value: &[u8]) -> Result<(), Option<c_int>> {
        let eq = value.iter().position(|&c| c == b'=').ok_or(None)?;
        let (target, file) = (&value[..eq], &value[eq + 1..]);

        if self.files.len() == UPROBE_FILES_MAX
            || target.first() != Some(&b'/')
            || file.is_empty()
            || target.len() >= UPROBE_PATH_MAX as usize
            || self.files.iter().any(|f| f.target == target)
        {
            return Err(None);
        }
        let file = realpath(file).map_err(Some)?;
        let meta = std::fs::metadata(OsStr::from_bytes(&file)).map_err(|e| Some(errno_of(&e)))?;
        if !meta.is_file() {
            return Err(Some(-EINVAL));
        }
        self.files.push(UprobeFile {
            target: target.to_vec(),
            file,
            used: Cell::new(false),
        });
        Ok(())
    }

    /// `--sysroot`: the error when `dir` is no directory.
    pub(crate) fn set_sysroot(&mut self, dir: &[u8]) -> Result<(), c_int> {
        let path = realpath(dir)?;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(O_PATH | O_DIRECTORY)
            .open(OsStr::from_bytes(&path))
            .map_err(|e| errno_of(&e))?;
        self.sysroot = Some(Sysroot {
            path,
            fd: dir.into(),
        });
        Ok(())
    }

    /// The file to read for the absolute `target`: a `--uprobe-file` for
    /// it, else `target` resolved inside the sysroot, so that a link in the
    /// copy resolves as it would on the target and an absolute one does
    /// not lead back into the build host's root, else `target` itself. The
    /// error comes with the name it was read as, where it has one.
    pub(crate) fn open(&self, target: &[u8]) -> Result<UprobeRead, (c_int, Option<Vec<u8>>)> {
        if let Some(f) = self.files.iter().find(|f| f.target == target) {
            f.used.set(true);
            if f.file.len() >= PATH_MAX {
                return Err((-ENAMETOOLONG, None));
            }
            info(
                format!(
                    "uprobe target {}: reading {}",
                    lossy(target),
                    lossy(&f.file)
                )
                .as_bytes(),
            );
            return Ok(UprobeRead {
                _fd: None,
                path: f.file.clone(),
                shown: f.file.clone(),
            });
        }
        if let Some(root) = &self.sysroot {
            let shown = [&root.path[..], target].concat();
            if shown.len() >= PATH_MAX {
                return Err((-ENAMETOOLONG, None));
            }
            let fd = CString::new(target)
                .map_err(|_| -EINVAL)
                .and_then(|t| open_in_root(&root.fd, &t))
                .map_err(|err| (err, Some(shown.clone())))?;
            // libelf opens a path, so it gets the descriptor's.
            let path = format!("/proc/self/fd/{}", fd.as_raw_fd()).into_bytes();
            info(format!("uprobe target {}: reading {}", lossy(target), lossy(&shown)).as_bytes());
            return Ok(UprobeRead {
                _fd: Some(fd),
                path,
                shown,
            });
        }
        if target.len() >= PATH_MAX {
            return Err((-ENAMETOOLONG, None));
        }
        Ok(UprobeRead {
            _fd: None,
            path: target.to_vec(),
            shown: target.to_vec(),
        })
    }

    /// Ok when every `--uprobe-file` matched a target, else -ENOENT, with
    /// each one that did not logged under `cmd`.
    pub(crate) fn check_used(&self, cmd: &str) -> Result<(), c_int> {
        let mut ret = Ok(());

        for f in self.files.iter().filter(|f| !f.used.get()) {
            error(
                format!(
                    "{cmd}: --uprobe-file {} names no binary a uprobe section probes",
                    lossy(&f.target)
                )
                .as_bytes(),
            );
            ret = Err(-ENOENT);
        }
        ret
    }
}

#[cfg(test)]
mod tests;

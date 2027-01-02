// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The work directory the driver empties.

use bpf_go::{check_work_dir, clean};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

#[test]
fn empties_a_tree_with_read_only_directories_but_not_symlink_targets() {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("clean");
    let _ = fs::remove_dir_all(&base);
    let work = base.join("work");
    let outside = base.join("outside");
    fs::create_dir_all(work.join("gomodcache/m@v0/sub")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep"), "x").unwrap();
    fs::write(work.join("gomodcache/m@v0/sub/f.go"), "x").unwrap();
    symlink(&outside, work.join("link")).unwrap();
    for d in ["gomodcache/m@v0/sub", "gomodcache/m@v0"] {
        fs::set_permissions(work.join(d), fs::Permissions::from_mode(0o555)).unwrap();
    }
    assert!(check_work_dir(&work).is_err());
    clean(&work).unwrap();
    assert!(check_work_dir(&work).is_ok());
    assert!(outside.join("keep").exists());
    fs::remove_dir_all(&base).unwrap();
}

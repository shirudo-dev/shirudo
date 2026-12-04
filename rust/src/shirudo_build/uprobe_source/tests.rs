// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;

use super::*;
use crate::errno::{EINVAL, ENOENT, ENOTDIR};
use crate::testutil::TempDir;

fn bytes(p: &std::path::Path) -> Vec<u8> {
    p.as_os_str().as_bytes().to_vec()
}

fn file_value(target: &str, file: &std::path::Path) -> Vec<u8> {
    [target.as_bytes(), b"=", &bytes(file)].concat()
}

#[test]
fn a_uprobe_file_takes_an_absolute_path_once() {
    let dir = TempDir::new();
    let lib = dir.join("libssl.so.3");
    std::fs::write(&lib, b"lib").unwrap();
    let mut src = UprobeSource::default();

    for bad in [
        b"/usr/lib/libssl.so.3".to_vec(),
        file_value("usr/lib/libssl.so.3", &lib),
        file_value("", &lib),
        b"/usr/lib/libssl.so.3=".to_vec(),
        file_value(&format!("/{}", "a".repeat(4095)), &lib),
    ] {
        assert_eq!(src.add_file(&bad), Err(None), "{}", lossy(&bad));
    }
    assert_eq!(
        src.add_file(&file_value("/usr/lib/libssl.so.3", &lib)),
        Ok(())
    );
    assert_eq!(
        src.add_file(&file_value("/usr/lib/libssl.so.3", &lib)),
        Err(None)
    );
    for i in 1..UPROBE_FILES_MAX {
        assert_eq!(
            src.add_file(&file_value(&format!("/lib/{i}"), &lib)),
            Ok(())
        );
    }
    assert_eq!(src.add_file(&file_value("/lib/one-more", &lib)), Err(None));
}

#[test]
fn a_uprobe_file_is_a_regular_file_that_exists() {
    let dir = TempDir::new();
    let mut src = UprobeSource::default();

    assert_eq!(
        src.add_file(&file_value("/lib/a", &dir.join("missing"))),
        Err(Some(-ENOENT))
    );
    assert_eq!(
        src.add_file(&file_value("/lib/a", &dir.join(""))),
        Err(Some(-EINVAL))
    );
    assert!(!src.is_set());
}

#[test]
fn a_uprobe_file_is_read_as_its_resolved_path_and_counts_as_used() {
    let dir = TempDir::new();
    let lib = dir.join("lib.so");
    std::fs::write(&lib, b"lib").unwrap();
    symlink(&lib, dir.join("link.so")).unwrap();
    let mut src = UprobeSource::default();

    assert_eq!(
        src.add_file(&file_value("/usr/lib/lib.so", &dir.join("link.so"))),
        Ok(())
    );
    assert_eq!(src.add_file(&file_value("/usr/lib/other.so", &lib)), Ok(()));
    assert_eq!(src.check_used("build"), Err(-ENOENT));
    let rd = src.open(b"/usr/lib/lib.so").ok().unwrap();
    let resolved = bytes(&std::fs::canonicalize(&lib).unwrap());
    assert_eq!(rd.path, resolved);
    assert_eq!(rd.shown, resolved);
    assert_eq!(src.check_used("build"), Err(-ENOENT));
    assert!(src.open(b"/usr/lib/other.so").is_ok());
    assert_eq!(src.check_used("build"), Ok(()));
}

#[test]
fn without_a_source_the_target_is_read() {
    let src = UprobeSource::default();
    let rd = src.open(b"/usr/lib/libssl.so.3").ok().unwrap();

    assert_eq!(rd.path, b"/usr/lib/libssl.so.3");
    assert_eq!(rd.shown, b"/usr/lib/libssl.so.3");
    assert_eq!(src.check_used("build"), Ok(()));
}

#[test]
fn a_sysroot_is_a_directory() {
    let dir = TempDir::new();
    std::fs::write(dir.join("file"), b"x").unwrap();
    let mut src = UprobeSource::default();

    assert_eq!(src.set_sysroot(&bytes(&dir.join("missing"))), Err(-ENOENT));
    assert_eq!(src.set_sysroot(&bytes(&dir.join("file"))), Err(-ENOTDIR));
    assert!(!src.is_set());
    assert_eq!(src.set_sysroot(&bytes(&dir.join(""))), Ok(()));
    assert!(src.is_set());
}

#[test]
fn a_sysroot_resolves_links_inside_itself() {
    let dir = TempDir::new();
    let root = dir.join("root");
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    std::fs::create_dir_all(root.join("lib")).unwrap();
    std::fs::write(root.join("usr/lib/libssl.so.3"), b"target's").unwrap();
    // Absolute links, as a copy of the target's root holds them.
    symlink("/usr/lib/libssl.so.3", root.join("lib/libssl.so.3")).unwrap();
    symlink("/etc/passwd", root.join("lib/host")).unwrap();
    let mut src = UprobeSource::default();
    assert_eq!(src.set_sysroot(&bytes(&root)), Ok(()));
    let shown_root = bytes(&std::fs::canonicalize(&root).unwrap());

    let rd = src.open(b"/lib/libssl.so.3").ok().unwrap();
    assert_eq!(rd.shown, [&shown_root[..], b"/lib/libssl.so.3"].concat());
    assert!(rd.path.starts_with(b"/proc/self/fd/"));
    assert_eq!(
        std::fs::read(OsStr::from_bytes(&rd.path)).unwrap(),
        b"target's"
    );

    let Err((err, shown)) = src.open(b"/lib/host") else {
        panic!("a link out of the sysroot reached the host's file");
    };
    assert_eq!(err, -ENOENT);
    assert_eq!(shown, Some([&shown_root[..], b"/lib/host"].concat()));
    assert!(matches!(src.open(b"/../../etc/passwd"), Err((e, _)) if e == -ENOENT));
    assert!(matches!(src.open(b"/usr/lib"), Err((e, _)) if e == -EINVAL));
}

#[test]
fn a_uprobe_file_wins_over_the_sysroot() {
    let dir = TempDir::new();
    let root = dir.join("root");
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    std::fs::write(root.join("usr/lib/libssl.so.3"), b"root's").unwrap();
    let copy = dir.join("copy.so");
    std::fs::write(&copy, b"copy").unwrap();
    let mut src = UprobeSource::default();
    assert_eq!(src.set_sysroot(&bytes(&root)), Ok(()));
    assert_eq!(
        src.add_file(&file_value("/usr/lib/libssl.so.3", &copy)),
        Ok(())
    );

    let rd = src.open(b"/usr/lib/libssl.so.3").ok().unwrap();
    assert_eq!(rd.path, bytes(&std::fs::canonicalize(&copy).unwrap()));
}

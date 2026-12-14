// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::*;
use crate::errno::E2BIG;
use crate::sys::libc::setxattr;
use crate::testutil::TempDir;
use crate::util::upatch::{ATTACH_KPROBE_MULTI, ATTACH_UPROBE_MULTI};
use std::os::unix::fs::symlink;

const BIT: u64 = 0x100;

#[derive(Default)]
struct Seen {
    nr: usize,
    path: Vec<u8>,
    why: Vec<u8>,
}

impl Seen {
    fn note(&mut self) -> impl FnMut(&[u8], &[u8]) -> c_int + '_ {
        |path, why| {
            if why.len() >= 64 {
                return -E2BIG;
            }
            self.nr += 1;
            self.path = path.to_vec();
            self.why = why.to_vec();
            0
        }
    }
}

fn bytes(path: &std::path::Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_vec()
}

fn write_file(path: &std::path::Path, text: &str) {
    fs::write(path, text).unwrap();
}

/// This suite's binary: an ELF with a build ID where the linker gives one.
fn copy_self(path: &std::path::Path) {
    let tmp = path.with_extension("tmp");
    fs::copy("/proc/self/exe", &tmp).unwrap();
    fs::rename(&tmp, path).unwrap();
}

/// One uprobe program on `target`, as a load of that file leaves it, or
/// None where this suite's binary has no build ID.
fn probe_target(target: &std::path::Path) -> Option<(ProgSpec, Probed)> {
    copy_self(target);
    let file = File::open(target).unwrap();
    let Ok(id) = elf_target::build_id(&file) else {
        eprintln!("skipped: this suite's binary has no build ID");
        return None;
    };
    let st = file.metadata().unwrap();
    let mut spec = ProgSpec::new();
    spec.kind = ATTACH_UPROBE_MULTI;
    spec.uprobe_path = [bytes(target), vec![0]].concat();
    spec.build_id[..id.len()].copy_from_slice(&id);
    spec.build_id_len = id.len() as u32;
    Some((
        spec,
        Probed {
            dev: st.dev(),
            ino: st.ino(),
        },
    ))
}

fn uncovered(specs: &[ProgSpec], probed: &[Probed], seen: &mut Seen) -> c_int {
    let files = Files {
        specs,
        probed,
        labels: None,
    };
    each_uncovered(&files, &mut seen.note())
}

#[test]
#[cfg_attr(miri, ignore = "uses the file system")]
fn the_probed_file_is_covered() {
    let dir = TempDir::new();
    let Some((spec, probed)) = probe_target(&dir.join("target")) else {
        return;
    };
    let mut seen = Seen::default();

    assert_eq!(uncovered(&[spec], &[probed], &mut seen), 0);
    assert_eq!(seen.nr, 0);
}

#[test]
#[cfg_attr(miri, ignore = "uses the file system")]
fn a_copy_renamed_over_it_is_reported() {
    let dir = TempDir::new();
    let target = dir.join("target");
    let Some((spec, probed)) = probe_target(&target) else {
        return;
    };
    let mut seen = Seen::default();

    copy_self(&dir.join("other"));
    fs::rename(dir.join("other"), &target).unwrap();
    assert_eq!(uncovered(&[spec], &[probed], &mut seen), 0);
    assert_eq!(seen.nr, 1);
    assert_eq!(seen.path, bytes(&target));
    assert_eq!(seen.why, b"replaced by a copy of the same build");
}

#[test]
#[cfg_attr(miri, ignore = "uses the file system")]
fn another_file_renamed_over_it_is_reported() {
    let dir = TempDir::new();
    let target = dir.join("target");
    let Some((spec, probed)) = probe_target(&target) else {
        return;
    };
    let mut seen = Seen::default();

    write_file(&dir.join("other"), "not the build the upatch was made for");
    fs::rename(dir.join("other"), &target).unwrap();
    assert_eq!(uncovered(&[spec], &[probed], &mut seen), 0);
    assert_eq!(seen.nr, 1);
    assert_eq!(seen.why, b"replaced by another build");
}

#[test]
#[cfg_attr(miri, ignore = "uses the file system")]
fn other_bytes_in_the_same_inode_are_reported() {
    let dir = TempDir::new();
    let target = dir.join("target");
    let Some((spec, probed)) = probe_target(&target) else {
        return;
    };
    let mut seen = Seen::default();

    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&target)
        .unwrap();
    std::io::Write::write_all(&mut file, b"written over the probed file").unwrap();
    drop(file);
    assert_eq!(uncovered(&[spec], &[probed], &mut seen), 0);
    assert_eq!(seen.nr, 1);
    assert_eq!(seen.why, b"rewritten in place");
}

#[test]
#[cfg_attr(miri, ignore = "uses the file system")]
fn a_path_without_a_file_is_not_reported() {
    let dir = TempDir::new();
    let target = dir.join("target");
    let Some((spec, probed)) = probe_target(&target) else {
        return;
    };
    let mut seen = Seen::default();

    fs::remove_file(&target).unwrap();
    assert_eq!(uncovered(&[spec], &[probed], &mut seen), 0);
    assert_eq!(seen.nr, 0);
}

fn same_spec(spec: &ProgSpec) -> ProgSpec {
    let mut copy = ProgSpec::new();
    copy.kind = spec.kind;
    copy.uprobe_path = spec.uprobe_path.clone();
    copy.build_id = spec.build_id;
    copy.build_id_len = spec.build_id_len;
    copy
}

#[test]
#[cfg_attr(miri, ignore = "uses the file system")]
fn two_programs_on_one_path_report_it_once() {
    let dir = TempDir::new();
    let target = dir.join("target");
    let Some((spec, probed)) = probe_target(&target) else {
        return;
    };
    let mut kprobe = ProgSpec::new();
    kprobe.kind = ATTACH_KPROBE_MULTI;
    let specs = [same_spec(&spec), kprobe, spec];
    let mut seen = Seen::default();

    copy_self(&dir.join("other"));
    fs::rename(dir.join("other"), &target).unwrap();
    assert_eq!(uncovered(&specs, &[probed, probed], &mut seen), 0);
    assert_eq!(seen.nr, 1);
}

#[test]
#[cfg_attr(miri, ignore = "uses the file system")]
fn a_record_short_of_the_programs_is_refused() {
    let dir = TempDir::new();
    let Some((spec, probed)) = probe_target(&dir.join("target")) else {
        return;
    };
    let specs = [same_spec(&spec), spec];
    let mut seen = Seen::default();

    assert_eq!(uncovered(&specs, &[probed], &mut seen), -ENODATA);
    assert_eq!(uncovered(&specs, &[], &mut seen), -ENODATA);
    assert_eq!(seen.nr, 0);
}

/// The signed labels of a upatch with `count` entries, the first one for
/// `path`.
fn labels_of(path: &[u8], count: u32) -> Vec<u8> {
    let mut labels = vec![0u8; POLICY_LABEL_HEADER + POLICY_LABEL_ENTRY];
    labels[..4].copy_from_slice(&crate::util::upatch::POLICY_LABELS_MAGIC.to_le_bytes());
    labels[4..8].copy_from_slice(&crate::util::upatch::POLICY_LABELS_VERSION.to_le_bytes());
    labels[8..12].copy_from_slice(&count.to_le_bytes());
    let e = &mut labels[POLICY_LABEL_HEADER..];
    e[..8].copy_from_slice(&BIT.to_le_bytes());
    e[8..14].copy_from_slice(b"target");
    e[8 + POLICY_NAME_MAX..][..path.len()].copy_from_slice(path);
    labels
}

fn unlabeled(labels: &[u8], seen: &mut Seen) -> c_int {
    let files = Files {
        specs: &[],
        probed: &[],
        labels: Some(labels),
    };
    each_uncovered(&files, &mut seen.note())
}

/// Root alone writes a security xattr, and not every file system keeps
/// one.
fn set_label(path: &std::path::Path, label: u64) -> bool {
    let path = CString::new(bytes(path)).unwrap();
    // SAFETY: two C strings and the label.
    unsafe {
        setxattr(
            path.as_ptr(),
            XATTR_POLICY.as_ptr(),
            (&raw const label).cast(),
            size_of::<u64>(),
            0,
        ) == 0
    }
}

#[test]
#[cfg_attr(miri, ignore = "uses the file system")]
fn a_file_without_its_bit_is_reported() {
    let dir = TempDir::new();
    let target = dir.join("target");
    let labels = labels_of(&bytes(&target), 1);
    let mut seen = Seen::default();

    write_file(&target, "labeled by path");
    assert_eq!(unlabeled(&labels, &mut seen), 0);
    assert_eq!(seen.nr, 1);
    assert_eq!(seen.path, bytes(&target));
    assert_eq!(seen.why, b"no policy label");
    if set_label(&target, BIT << 1) {
        assert_eq!(unlabeled(&labels, &mut seen), 0);
        assert_eq!(seen.nr, 2);
    }
}

#[test]
#[cfg_attr(miri, ignore = "uses the file system")]
fn a_file_with_its_bit_is_covered() {
    let dir = TempDir::new();
    let target = dir.join("target");
    let labels = labels_of(&bytes(&target), 1);
    let mut seen = Seen::default();

    write_file(&target, "labeled by path");
    if !set_label(&target, BIT | 1) {
        eprintln!("skipped: cannot set a security xattr here");
        return;
    }
    assert_eq!(unlabeled(&labels, &mut seen), 0);
    assert_eq!(seen.nr, 0);
}

#[test]
#[cfg_attr(miri, ignore = "uses the file system")]
fn a_label_on_no_file_is_not_reported() {
    let dir = TempDir::new();
    let mut seen = Seen::default();

    assert_eq!(
        unlabeled(&labels_of(&bytes(&dir.join("target")), 1), &mut seen),
        0
    );
    assert_eq!(
        unlabeled(&labels_of(&bytes(&dir.join("gone/*.so")), 1), &mut seen),
        0
    );
    assert_eq!(seen.nr, 0);
}

#[test]
#[cfg_attr(miri, ignore = "uses the file system")]
fn a_pattern_reports_its_regular_files() {
    let dir = TempDir::new();
    let lib = dir.join("lib.so");
    let mut seen = Seen::default();

    write_file(&dir.join("target"), "no match");
    write_file(&lib, "a match");
    symlink(dir.join("target"), dir.join("link.so")).unwrap();
    assert_eq!(
        unlabeled(&labels_of(&bytes(&dir.join("*.so")), 1), &mut seen),
        0
    );
    assert_eq!(seen.nr, 1);
    assert_eq!(seen.path, bytes(&lib));
}

#[test]
#[cfg_attr(miri, ignore = "uses the file system")]
fn a_replaced_file_is_reported_once() {
    let dir = TempDir::new();
    let target = dir.join("target");
    let Some((spec, probed)) = probe_target(&target) else {
        return;
    };
    let labels = labels_of(&bytes(&target), 1);
    let specs = [spec];
    let probed = [probed];
    let files = Files {
        specs: &specs,
        probed: &probed,
        labels: Some(&labels),
    };
    let mut seen = Seen::default();

    assert_eq!(each_uncovered(&files, &mut seen.note()), 0);
    assert_eq!(seen.nr, 1);
    assert_eq!(seen.why, b"no policy label");
    copy_self(&dir.join("other"));
    fs::rename(dir.join("other"), &target).unwrap();
    seen.nr = 0;
    assert_eq!(each_uncovered(&files, &mut seen.note()), 0);
    assert_eq!(seen.nr, 1);
    assert_eq!(seen.why, b"replaced by a copy of the same build");
}

#[test]
#[cfg_attr(miri, ignore = "uses the file system")]
fn labels_are_checked_past_a_short_record() {
    let dir = TempDir::new();
    let target = dir.join("target");
    let Some((spec, _)) = probe_target(&target) else {
        return;
    };
    let labels = labels_of(&bytes(&target), 1);
    let specs = [spec];
    let files = Files {
        specs: &specs,
        probed: &[],
        labels: Some(&labels),
    };
    let mut seen = Seen::default();

    assert_eq!(each_uncovered(&files, &mut seen.note()), -ENODATA);
    assert_eq!(seen.nr, 1);
    assert_eq!(seen.why, b"no policy label");
}

#[test]
fn labels_that_do_not_parse_are_refused() {
    let mut seen = Seen::default();
    let labels = labels_of(b"/usr/bin/true", 1);

    assert_eq!(unlabeled(&labels[..4], &mut seen), -EINVAL);
    assert_eq!(unlabeled(&labels[..labels.len() - 1], &mut seen), -EINVAL);
    assert_eq!(
        unlabeled(&labels_of(b"/usr/bin/true", 2), &mut seen),
        -EINVAL
    );
    assert_eq!(
        unlabeled(&labels_of(b"relative/path", 1), &mut seen),
        -EINVAL
    );
    assert_eq!(seen.nr, 0);
}

#[test]
fn the_record_reads_back_as_written() {
    let files = [
        Probed { dev: 1, ino: 2 },
        Probed {
            dev: u64::MAX,
            ino: 3,
        },
    ];
    let raw = Probed::encode(&files);

    assert_eq!(raw.len(), 2 * PROBED_LEN);
    assert_eq!(
        u64::from_ne_bytes(raw[16..24].try_into().unwrap()),
        u64::MAX
    );
}

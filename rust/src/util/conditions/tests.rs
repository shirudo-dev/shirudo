// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::*;
use crate::errno::{EACCES, EBADMSG, EINVAL, ENODATA, ENOENT, ESTALE, EXDEV};
use crate::text::{cstr, find};

/// A reachable, parsed status with the LSM attached.
fn input<'a>() -> ConditionsInput<'a> {
    ConditionsInput {
        reachable: true,
        parsed: true,
        lsm_attached: 1,
        ..Default::default()
    }
}

/// The status and detail of condition `kind` for `i`.
fn condition_of(i: &ConditionsInput<'_>, kind: &CStr) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut c = [Condition::empty(); CONDITIONS_MAX];
    let n = conditions(i, &mut c);

    c[..n].iter().find_map(|c| {
        (c.kind == kind).then(|| (c.status.to_bytes().to_vec(), cstr(&c.detail).to_vec()))
    })
}

fn upatches_measured(i: &ConditionsInput<'_>) -> (Vec<u8>, Vec<u8>) {
    condition_of(i, c"UpatchesMeasured").unwrap()
}

fn has(text: &[u8], part: &[u8]) -> bool {
    find(text, part).is_some()
}

fn reason(i: &ConditionsInput<'_>) -> Vec<u8> {
    status_reason(i).to_bytes().to_vec()
}

#[test]
fn unreachable_reason_keeps_all_caller_text() {
    let text = std::ffi::CString::new(vec![b'x'; 256]).unwrap();
    let mut i = input();
    i.reachable = false;
    i.unreach = Some(&text);

    assert_eq!(status_verdict(&i), c"unreachable");
    assert_eq!(status_reason(&i), text.as_c_str());
    i.unreach = None;
    assert_eq!(status_reason(&i), c"");
}

#[test]
fn changed_xdp_archive_is_tampered() {
    let mut i = input();
    i.xdp_tampered = 1;
    i.xdp_tampered_detail = Some(c"fix");
    let (status, detail) = upatches_measured(&i);

    assert_eq!(status, b"ALERT");
    assert!(has(&detail, b"1 XDP archives differ") && has(&detail, b"fix"));
    assert_eq!(status_verdict(&i), c"tampered");
}

#[test]
fn a_changed_archive_outranks_a_pin_warning() {
    let mut i = input();
    i.lsm_attached = 0;
    i.pins_rc = -ENOENT;
    i.xdp_tampered = 2;

    assert_eq!(upatches_measured(&i).0, b"ALERT");
}

#[test]
fn a_lost_link_is_tampered() {
    let mut i = input();
    i.lsm_attached = 0;
    i.pins_rc = -ENOENT;
    i.links_lost = 1;
    i.links_lost_detail = Some(c"fix");
    let (status, detail) = upatches_measured(&i);

    assert_eq!(status, b"ALERT");
    assert!(has(&detail, b"missing a link or their archive: fix"));
    assert_eq!(status_verdict(&i), c"tampered");
}

#[test]
fn records_the_register_does_not_vouch_for_are_tampered() {
    let mut i = input();
    i.pins_rc = -EBADMSG;
    let (status, detail) = upatches_measured(&i);

    assert_eq!(status, b"ALERT");
    assert!(has(&detail, b"do not fold to the measurement register"));
    assert_eq!(status_verdict(&i), c"tampered");
    assert!(has(&reason(&i), b"do not fold to the measurement register"));
}

#[test]
fn a_check_that_could_not_run_warns() {
    let mut i = input();
    i.checks_rc = -EACCES;
    let (status, detail) = upatches_measured(&i);

    assert_eq!(status, b"WARN");
    assert!(has(&detail, b"not checked"));
    assert_ne!(status_verdict(&i), c"tampered");
}

#[test]
fn no_change_leaves_the_condition_alone() {
    let i = input();

    assert_eq!(upatches_measured(&i).0, b"OK");
    assert_ne!(status_verdict(&i), c"tampered");
}

/// Reachable, parsed, the LSM attached, the keyring there and the chain
/// seen: what an XDP condition needs to stand alone.
fn healthy<'a>() -> ConditionsInput<'a> {
    let mut i = input();
    i.keyring_present = 1;
    i.chain_seen = 1;
    i
}

#[test]
fn an_uncovered_device_degrades() {
    let mut i = healthy();
    i.xdp_uncovered = 1;
    i.xdp_uncovered_detail = Some(c"fw on eth1 (no multi-buffer XDP)");
    let (status, detail) = condition_of(&i, c"XdpCovered").unwrap();

    assert_eq!(status, b"WARN");
    assert!(has(&detail, b"fw on eth1 (no multi-buffer XDP)"));
    assert_eq!(status_verdict(&i), c"degraded");
    assert!(has(&reason(&i), b"XDP upatch selects"));
}

#[test]
fn unchecked_coverage_warns_without_degrading() {
    let mut i = healthy();
    i.xdp_coverage_rc = -EACCES;
    let (status, detail) = condition_of(&i, c"XdpCovered").unwrap();

    assert_eq!(status, b"WARN");
    assert!(has(&detail, b"not checked"));
    assert_eq!(status_verdict(&i), c"ok");
    i.xdp_coverage_rc = -EXDEV;
    assert_eq!(
        condition_of(&i, c"XdpCovered").unwrap().1,
        b"XDP coverage not checked: not in the initial network namespace"
    );
}

#[test]
fn covered_devices_are_ok() {
    let i = healthy();

    assert_eq!(condition_of(&i, c"XdpCovered").unwrap().0, b"OK");
    assert_eq!(status_verdict(&i), c"ok");
}

#[test]
fn a_long_list_is_cut_not_dropped() {
    let mut names = [b'x'; 255].to_vec();
    names[..10].copy_from_slice(b"fw on eth1");
    let names = std::ffi::CString::new(names).unwrap();
    let mut i = healthy();
    i.xdp_uncovered = 20;
    i.xdp_uncovered_detail = Some(&names);
    let detail = condition_of(&i, c"XdpCovered").unwrap().1;

    assert_eq!(detail.len(), 191);
    assert!(has(&detail, b"fw on eth1"));
    assert!(detail.ends_with(b"..."));
}

#[test]
fn an_uncovered_file_degrades() {
    let mut i = healthy();
    i.binaries_uncovered = 1;
    i.binaries_uncovered_detail = Some(c"tls on /usr/lib/libssl.so.3 (replaced by another build)");
    let (status, detail) = condition_of(&i, c"BinariesCovered").unwrap();

    assert_eq!(status, b"WARN");
    assert_eq!(
        detail,
        b"1 files run without their upatch: tls on /usr/lib/libssl.so.3 (replaced by another build)"
    );
    assert_eq!(status_verdict(&i), c"degraded");
    assert_eq!(
        reason(&i),
        b"a file a upatch labels or probes runs without it"
    );
    i.xdp_uncovered = 1;
    assert!(has(&reason(&i), b"XDP upatch selects"));
}

#[test]
fn unchecked_file_coverage_warns_without_degrading() {
    let mut i = healthy();
    i.binaries_coverage_rc = -EACCES;
    let (status, detail) = condition_of(&i, c"BinariesCovered").unwrap();

    assert_eq!(status, b"WARN");
    assert!(has(&detail, b"file coverage not checked: "));
    assert_eq!(status_verdict(&i), c"ok");
    i.binaries_coverage_rc = -ESTALE;
    assert_eq!(
        condition_of(&i, c"BinariesCovered").unwrap().1,
        b"file coverage not checked: an archive differs from the loaded payload"
    );
    i.binaries_coverage_rc = -ENODATA;
    assert_eq!(
        condition_of(&i, c"BinariesCovered").unwrap().1,
        b"file coverage not checked: a load left no record of the files it probes"
    );
}

#[test]
fn covered_files_are_ok() {
    let i = healthy();

    assert_eq!(condition_of(&i, c"BinariesCovered").unwrap().0, b"OK");
    assert_eq!(status_verdict(&i), c"ok");
    assert_eq!(reason(&i), b"");
}

#[test]
fn an_incomplete_tree_operation_degrades() {
    let mut i = healthy();
    i.tree_configured = 1;
    i.tree_pending = 1;
    i.tree_pending_seq = 9;
    i.tree_pending_id = Some(c"tls-pqc-kex");
    let (status, detail) = condition_of(&i, c"TreeApplied").unwrap();

    assert_eq!(status, b"WARN");
    assert_eq!(detail, b"operation 9 for tls-pqc-kex did not complete");
    assert_eq!(status_verdict(&i), c"degraded");
    assert_eq!(reason(&i), b"a tree operation did not complete");
    i.tree_pending_id = None;
    i.tree_pending_rc = -EINVAL;
    assert_eq!(
        condition_of(&i, c"TreeApplied").unwrap().1,
        b"an operation did not complete, pending.json unreadable"
    );
    assert_eq!(status_verdict(&i), c"degraded");
    i.binaries_uncovered = 1;
    assert_eq!(
        reason(&i),
        b"a file a upatch labels or probes runs without it"
    );
}

#[test]
fn an_unchecked_tree_warns_without_degrading() {
    let mut i = healthy();
    i.tree_configured = 1;
    i.tree_pending_rc = -EACCES;
    let (status, detail) = condition_of(&i, c"TreeApplied").unwrap();

    assert_eq!(status, b"WARN");
    assert!(has(&detail, b"incomplete operations not checked: "));
    assert_eq!(status_verdict(&i), c"ok");
}

#[test]
fn a_finished_or_absent_tree_is_ok() {
    let mut i = healthy();

    assert_eq!(
        condition_of(&i, c"TreeApplied").unwrap(),
        (b"OK".to_vec(), b"no upatch tree configured".to_vec())
    );
    i.tree_configured = 1;
    assert_eq!(
        condition_of(&i, c"TreeApplied").unwrap(),
        (b"OK".to_vec(), b"no operation left incomplete".to_vec())
    );
    assert_eq!(status_verdict(&i), c"ok");
}

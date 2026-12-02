// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The record an operator puts in the upatch service's catalog.
//! Whatever the parser accepts has the form the store and bpm tree
//! append rely on, and reads back from its row as the record it was.

#![no_main]

use enroll_server::server::Reply;
use enroll_server::upatch::names::Reference;
use enroll_server::upatch::proto::{RECORD_MAX, Selector, UPATCH_SCHEMA, parse_upatch};
use libfuzzer_sys::fuzz_target;

/// What bpm_package_name_ok() and bpm_version_ok() take, said again
/// without the service's own rules.
fn a_component(s: &str, plus: bool) -> bool {
    (1..128).contains(&s.len())
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') || (plus && b == b'+'))
}

fuzz_target!(|data: &[u8]| {
    let Ok(upatch) = parse_upatch("xfs-fix", data) else {
        return;
    };
    assert!(data.len() <= RECORD_MAX);
    assert!(a_component(&upatch.package, false) && a_component(&upatch.version, true));
    // The reference is the package at its version, on an endpoint bpm
    // tree append takes, in characters that are the same in a URL.
    let reference = &upatch.reference;
    assert!(reference.ends_with(&format!("/{}:{}", upatch.package, upatch.version)));
    assert!(reference.starts_with("oci://") && reference.len() < 512 + 128);
    assert!(reference.bytes().all(|b| b.is_ascii_graphic()));
    assert!(!reference.contains(['?', '#', '@', '\\']) && !reference.contains(".."));
    assert!(Reference::parse(reference).is_some());
    let digest = upatch.manifest_digest.strip_prefix("sha256:").unwrap();
    assert!(digest.len() == 64 && digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    // Each advisory once, in byte order, in characters an Array(String)
    // parameter takes without a quote.
    assert!(upatch.fixes.len() <= 16);
    assert!(upatch.fixes.windows(2).all(|pair| pair[0] < pair[1]));
    for fix in &upatch.fixes {
        assert!((1..256).contains(&fix.len()));
        assert!(!fix.contains(['\'', '\\', ',', '[', ']']));
    }
    assert!(upatch.description.len() <= 1024);
    assert!(!upatch.description.chars().any(char::is_control));
    // The selector is an object in the one form a row holds it in.
    let selector = upatch.selector.as_str();
    assert!(selector.len() <= 1024 && selector.starts_with('{'));
    assert_eq!(Selector::stored(selector).as_ref(), Some(&upatch.selector));
    // The reply is the record again.
    let reply = Reply::document(200, &upatch.doc(Some(UPATCH_SCHEMA)));
    assert!(reply.status == 200 && reply.json);
    assert_eq!(parse_upatch("xfs-fix", &reply.body).as_ref(), Ok(&upatch));
});

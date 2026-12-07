// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the upatch service reads of a command's output: the
//! publication bpm tree show printed, the line bpm tree create and
//! bpm tree append print, and the lines of bpm tree merge. shirudo verified the publication, but the
//! service decides from these values whether its own change was
//! published, and writes them to its table.

#![no_main]

use enroll_server::upatch::publisher::{Merged, parse_merged, parse_published, parse_show};
use libfuzzer_sys::fuzz_target;

const ENDPOINT: &str = "oci://registry.example.com/acme/trees/qa-observe";

fn is_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// A tree ID as bpm_package_name_ok() takes it.
fn is_tree_id(s: &str) -> bool {
    (1..128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fuzz_target!(|data: &[u8]| {
    if let Some(digest) = parse_published(data, ENDPOINT) {
        assert!(is_digest(&digest));
        // The whole line, and nothing beside it.
        let line = format!("{ENDPOINT}:stable {digest}\n");
        assert_eq!(data, line.as_bytes());
    }
    match parse_merged(data, ENDPOINT) {
        Some(Merged::Nothing) => assert!(data.is_empty()),
        // Whole lines of that form, of which the digest is the last's.
        Some(Merged::Published(digest)) => {
            assert!(is_digest(&digest));
            let text = std::str::from_utf8(data).unwrap();
            assert!(text.ends_with(&format!("{ENDPOINT}:stable {digest}\n")));
            for line in text.strip_suffix('\n').unwrap().split('\n') {
                let named = line.strip_prefix(ENDPOINT).and_then(|l| l.strip_prefix(":stable "));
                assert!(named.is_some_and(is_digest));
            }
        }
        Some(Merged::Unsure) => panic!("output is never unsure"),
        None => assert!(!data.is_empty()),
    }
    let Ok(shown) = parse_show(data) else {
        return;
    };
    assert!(is_digest(&shown.manifest_digest));
    assert!(is_tree_id(&shown.tree_id));
    assert!(shown.parent.as_deref().is_none_or(is_digest));
    assert!(shown.accepts.len() <= 16);
    assert!(shown.accepts.iter().all(|tree| is_tree_id(tree)));
    assert!(shown.accepts.windows(2).all(|pair| pair[0] <= pair[1]));
    assert!(shown.merge_from.len() <= 16);
    assert!(shown.merge_from.iter().all(|tree| is_tree_id(tree)));
    assert!(shown.merge_from.windows(2).all(|pair| pair[0] <= pair[1]));
    // The head is where the operations end, and the newest operation
    // is the head's.
    assert!(shown.base_seq <= shown.head_seq);
    match &shown.last {
        Some((seq, op, id)) => {
            assert!(shown.base_seq < shown.head_seq && *seq == shown.head_seq);
            assert!(op == "add" || op == "delete");
            assert!(!id.is_empty() && !id.starts_with('.') && id.len() <= 255);
            assert!(id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')));
        }
        None => assert_eq!(shown.base_seq, shown.head_seq),
    }
});

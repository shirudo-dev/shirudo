// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the SBOM service reads of a call before it knows the caller's
//! images: the query string, and the place a list goes on after. A
//! value it accepts becomes an argument of a job or a parameter of a
//! statement, so it must be in its form, and a place the service
//! writes as `next` must read back as itself.

#![no_main]

use enroll_server::sbom::names::{self, FindingPlace, Key};
use enroll_server::sbom::proto::{self, Takes};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for bits in 0..8u8 {
        let takes = Takes {
            root: bits & 1 != 0,
            built_at: bits & 2 != 0,
            list: bits & 4 != 0,
        };
        let Some(asked) = proto::asked(Some(text), takes) else {
            continue;
        };
        // Only the keys the call takes, each in its form.
        assert!(takes.root || asked.root.is_none());
        assert!(takes.built_at || asked.built_at.is_none());
        assert!(takes.list || (asked.after.is_none() && asked.limit.is_none()));
        if let Some(root) = asked.root {
            assert!(names::is_root(root));
        }
        if let Some(time) = asked.built_at {
            // The job gets the time as text, and reads the same time.
            assert!(time <= u64::from(u32::MAX));
            assert_eq!(names::built_at(&names::built_at_text(time)), Some(time));
        }
        if let Some(limit) = asked.limit {
            assert!((1..=9999).contains(&limit));
        }
    }

    if let Some(key) = Key::parse(text) {
        assert!(names::is_segment(&key.image_id) && names::is_segment(&key.image_version));
        assert!(key.image_root.is_empty() || names::is_root(&key.image_root));
        // A key has one place.
        assert_eq!(key.place(), text);
    }
    if let Some(place) = FindingPlace::parse(text) {
        for name in [&place.vuln_id, &place.package] {
            assert!((1..=names::FINDING_NAME_MAX).contains(&name.len()));
            assert!(!name.chars().any(char::is_control));
        }
        let next = FindingPlace::place(&place.vuln_id, &place.package);
        assert_eq!(FindingPlace::parse(&next), Some(place));
    }
    if let Some(decoded) = names::percent_decode(text) {
        let encoded = names::percent_encode(&decoded);
        assert_eq!(names::percent_decode(&encoded), Some(decoded));
    }
});

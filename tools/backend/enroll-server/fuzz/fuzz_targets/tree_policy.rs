// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The tree service's policy parser. The operator writes the file, but
//! a policy the service accepts must hold what the handlers assume of
//! it.

#![no_main]

use enroll_server::tree::policy::{POLICY_MAX, Policy};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(policy) = Policy::parse(data) else {
        return;
    };
    assert!(data.len() <= POLICY_MAX);
    // A limiter of no budget would refuse every node.
    assert!(policy.limits.per_ip_burst >= 1 && policy.limits.per_ip_per_minute >= 1);
    assert!((1..=3600).contains(&policy.assignment_ttl_s));
    let tokens = &policy.tokens;
    for claim in [&tokens.issuer, &tokens.audience] {
        assert!(!claim.is_empty() && claim.len() <= 255);
        assert!(!claim.chars().any(char::is_control));
    }
    assert!(tokens.keys_file.is_some() != tokens.keys_url.is_some());
    assert!((1..=86400).contains(&tokens.max_lifetime_s));
    assert!(tokens.leeway_s <= 300);
});

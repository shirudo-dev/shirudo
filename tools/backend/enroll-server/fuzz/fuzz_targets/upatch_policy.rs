// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The upatch service's policy parser. The operator writes the file,
//! but a policy the service accepts must hold what the handlers assume
//! of it.

#![no_main]

use enroll_server::upatch::names::Reference;
use enroll_server::upatch::policy::{POLICY_MAX, Policy};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(policy) = Policy::parse(data) else {
        return;
    };
    assert!(data.len() <= POLICY_MAX);
    // A limiter of no budget would refuse every operator.
    assert!(policy.limits.per_ip_burst >= 1 && policy.limits.per_ip_per_minute >= 1);
    let tokens = &policy.tokens;
    for claim in [&tokens.issuer, &tokens.audience] {
        assert!(!claim.is_empty() && claim.len() <= 255);
        assert!(!claim.chars().any(char::is_control));
    }
    assert!(tokens.keys_file.is_some() != tokens.keys_url.is_some());
    assert!((1..=86400).contains(&tokens.max_lifetime_s));
    assert!(tokens.leeway_s <= 300);

    assert!(!policy.tenants.is_empty());
    let registry = &policy.registry;
    assert!(!registry.is_empty() && !registry.contains(['/', '@', '?', '#']));
    for (name, tenant) in &policy.tenants {
        // A tenant is one a token can name.
        assert!((1..64).contains(&name.len()));
        assert!(name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')));
        // A package under the namespace is under this tenant's alone.
        let space = &tenant.namespace;
        assert!(!space.is_empty() && !space.starts_with('/') && !space.ends_with('/'));
        assert!(!space.contains("..") && !space.contains("//"));
        let reference = format!("oci://{registry}/{space}/p:1");
        if let Some(reference) = Reference::parse(&reference) {
            let holders = policy
                .tenants
                .values()
                .filter(|other| reference.is_under(registry, &other.namespace))
                .count();
            assert_eq!(holders, 1, "{name}");
        }
    }
});

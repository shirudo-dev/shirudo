// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The SBOM service's policy parser. The operator writes the file, but
//! a policy the service accepts must hold what the handlers assume of
//! it, and its store and its jobs directory become arguments of the
//! jobs.

#![no_main]

use enroll_server::sbom::policy::{JOBS_MAX, PATH_MAX, POLICY_MAX, Policy, is_store};
use enroll_server::sbom::proto::{LIST_FINDINGS_MAX, LIST_IMAGES_MAX, SBOM_BYTES_MAX};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(policy) = Policy::parse(data) else {
        return;
    };
    assert!(data.len() <= POLICY_MAX);
    let limits = &policy.limits;
    // A limiter of no budget would refuse every operator, and a service
    // without a job could change nothing.
    assert!(limits.per_ip_burst >= 1 && limits.per_ip_per_minute >= 1);
    assert!((1..=900).contains(&limits.command_timeout_s));
    assert!((1..=JOBS_MAX).contains(&limits.jobs));
    assert!((1..=SBOM_BYTES_MAX).contains(&limits.sbom_bytes));
    assert!((1..=LIST_IMAGES_MAX).contains(&limits.list_images));
    assert!((1..=LIST_FINDINGS_MAX).contains(&limits.list_findings));
    let tokens = &policy.tokens;
    for claim in [&tokens.issuer, &tokens.audience] {
        assert!(!claim.is_empty() && claim.len() <= 255);
        assert!(!claim.chars().any(char::is_control));
    }
    assert!(tokens.keys_file.is_some() != tokens.keys_url.is_some());
    assert!((1..=86400).contains(&tokens.max_lifetime_s));
    assert!(tokens.leeway_s <= 300);

    // What a job is handed as an argument: bounded, one line, and
    // never read as an option.
    for argument in [&policy.store, &policy.jobs_dir] {
        assert!(!argument.is_empty() && argument.len() <= PATH_MAX);
        assert!(!argument.chars().any(char::is_control));
        assert!(!argument.starts_with('-'));
    }
    assert!(is_store(&policy.store));
    let store = &policy.store;
    assert!(store.starts_with("file:///") || store.starts_with("s3://"));
    assert!(policy.jobs_dir.starts_with('/'));
});

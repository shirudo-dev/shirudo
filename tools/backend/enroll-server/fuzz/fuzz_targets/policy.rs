// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The policy parser. The operator writes the file, but a policy the
//! service accepts must hold what the handlers assume of it.

#![no_main]

use enroll_server::policy::{NODE_ID_MAX, Policy, SOURCE_MAX};
use enroll_server::tpm;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(policy) = Policy::parse(data) else {
        return;
    };
    assert!((1..=3600).contains(&policy.challenge_ttl_s));
    assert!(policy.aws.is_some() || policy.tpm.is_some());
    if let Some(aws) = &policy.aws {
        assert!(!aws.source.is_empty() && aws.source.len() <= SOURCE_MAX);
        assert!(!aws.accounts.is_empty() && !aws.regions.is_empty());
    }
    if let Some(tpm) = &policy.tpm {
        assert!(tpm.source.len() <= SOURCE_MAX);
        assert!(tpm.ek_ca.starts_with('/'));
        for (name, node_id) in &tpm.inventory {
            assert!(tpm::is_name(name));
            assert!(!node_id.is_empty() && node_id.len() <= NODE_ID_MAX);
            assert_eq!(tpm.node_of(name), Some(node_id.as_str()));
        }
    }
    if let Some(expect) = &policy.expect {
        // Every pin is an option and a value shirudo takes.
        for arg in expect.verify_args() {
            assert!(arg.bytes().all(|b| b.is_ascii_graphic()));
        }
    }
});

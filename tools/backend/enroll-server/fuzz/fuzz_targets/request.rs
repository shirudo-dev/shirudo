// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The request parser reads bytes anyone can send. Whatever it accepts
//! has the form the rest of the service relies on.

#![no_main]

use enroll_server::enroll::proto::{Claim, REQUEST_MAX, parse_request};
use enroll_server::enroll::policy;
use enroll_server::{hex, tpm};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(request) = parse_request(data) else {
        return;
    };
    assert!(data.len() <= REQUEST_MAX);
    assert!(tpm::is_name(&request.ak_name));
    match &request.claim {
        Claim::Aws { instance_id } => assert!(policy::is_instance_id(instance_id)),
        Claim::Tpm { ek, ek_certificate } => {
            assert!(ek.kind == "rsa" || ek.kind == "ecc");
            assert!(tpm::is_ek_name(&ek.name));
            let public = hex::decode(&ek.public).expect("hex");
            assert!(!public.is_empty() && public.len() <= tpm::PUBLIC_MAX);
            // The name check takes any public area without a panic.
            let _ = tpm::name_matches(&ek.public, &ek.name);
            // It goes into a file shirudo reads as a JSON string.
            assert!(ek_certificate.bytes().all(|b| b.is_ascii_graphic()));
        }
    }
});

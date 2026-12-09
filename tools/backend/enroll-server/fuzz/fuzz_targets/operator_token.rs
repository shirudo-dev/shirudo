// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The token check of the services' operator APIs, on bytes anyone
//! can send as a token, and the two parsers behind it: the claims, as
//! they are read once a signature holds, and the key file.

#![no_main]

use std::sync::OnceLock;

use enroll_server::names::is_name;
use enroll_server::operator::issuer::{SigningKey, jwks};
use enroll_server::operator::jwt::{KEYS_MAX, Keys, Verifier};
use enroll_server::operator::names::is_operator;
use enroll_server::operator::tokens::Tokens;
use libfuzzer_sys::fuzz_target;

const NOW: u64 = 1_800_000_000;

static VERIFIER: OnceLock<Verifier> = OnceLock::new();

/// A verifier whose two keys nobody else has: `ed` and `ec`, the kids
/// of the seed tokens.
fn verifier() -> Verifier {
    let ed = SigningKey::generate_ed25519().expect("a key");
    let ec = SigningKey::generate_p256().expect("a key");
    let keys = Keys::parse(jwks(&[("ed", &ed), ("ec", &ec)]).as_bytes()).expect("a key set");
    let tokens = Tokens {
        issuer: "https://issuer.test".into(),
        audience: "shirudo-tree".into(),
        keys_file: Some("/unused".into()),
        keys_url: None,
        keys_ca_file: None,
        keys_refresh_s: 300,
        max_lifetime_s: 3600,
        leeway_s: 60,
        operator_claim: "sub".into(),
        tenant_from: Default::default(),
    };
    Verifier::new(&tokens, keys)
}

fuzz_target!(|data: &[u8]| {
    let verifier = VERIFIER.get_or_init(verifier);
    if let Ok(token) = std::str::from_utf8(data) {
        // No input is a token of a key it has never seen.
        assert!(verifier.verify(token, NOW).is_err());
        assert!(verifier.verify(token, 0).is_err());
    }
    if let Ok(caller) = verifier.claims(data, NOW) {
        // What the store and the log are handed.
        assert!(is_name(&caller.tenant));
        assert!(is_operator(&caller.operator));
    }
    if let Ok(keys) = Keys::parse(data) {
        assert!((1..=KEYS_MAX).contains(&keys.len()));
    }
});

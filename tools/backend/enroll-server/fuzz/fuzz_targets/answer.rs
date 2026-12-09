// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The answer parser, the token it carries and the evidence fields the
//! service reads itself, on bytes anyone can send.

#![no_main]

use std::sync::OnceLock;

use enroll_server::enroll::proto::{SESSION_MAX, parse_answer, peek_evidence};
use enroll_server::enroll::session::TokenKey;
use libfuzzer_sys::fuzz_target;

static KEY: OnceLock<TokenKey> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let Ok(answer) = parse_answer(data) else {
        return;
    };
    assert!(!answer.session.is_empty() && answer.session.len() <= SESSION_MAX);
    assert!(answer.evidence.starts_with('{'));
    // The evidence is a part of the body, byte for byte.
    let body = std::str::from_utf8(data).expect("an accepted answer is UTF-8");
    assert!(body.contains(answer.evidence));
    // No input opens as a token of a key it has never seen.
    let key = KEY.get_or_init(|| TokenKey::generate().expect("a key"));
    assert!(key.open(&answer.session, 0).is_err());
    let seen = peek_evidence(answer.evidence);
    assert!(seen.boot_id.len() <= 64);
    assert!(seen.ek_public.len() <= 1024);
});

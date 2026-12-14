// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! fuzz-enroll: the replies of an enrollment service and the DMI
//! instance ID as a target reads them. What the parsers take keeps its
//! form: a session token goes back in an answer, a result names its node
//! without control bytes, and an instance ID reads back as itself.

use super::{Reason, answer_emit, challenge_parse, instance_id, result_parse};
use crate::fuzzing::fuzz_target;
use crate::text::find;
use crate::util::tpm_wire::{ID_OBJECT_LEN, ID_OBJECT_SHA384_LEN};

fn check_challenge(data: &[u8]) {
    let Ok(c) = challenge_parse(data) else {
        return;
    };
    let blob_len = if c.challenge.ek_rsa {
        ID_OBJECT_LEN
    } else {
        ID_OBJECT_SHA384_LEN
    };
    assert_eq!(c.challenge.blob.len(), blob_len);
    assert!(!c.challenge.secret.is_empty());
    let answer = answer_emit(&c.session, b"{}").expect("an answer for a session taken");
    assert!(find(&answer, &c.session).is_some());
}

fn check_result(data: &[u8]) {
    let Ok(r) = result_parse(data) else {
        return;
    };
    assert!(!r.node_id.iter().any(|&c| c < 0x20 || c == 0x7f));
    if r.enrolled {
        assert!(r.ak_name.is_some() && !r.node_id.is_empty() && r.reason == Reason::None);
    } else {
        assert_ne!(r.reason, Reason::None);
    }
}

fn check_instance_id(data: &[u8]) {
    if let Ok(id) = instance_id(data) {
        assert_eq!(instance_id(&id).as_deref(), Ok(&id[..]));
    }
}

fuzz_target!(shirudo_fuzz_enroll, shirudo_fuzz_enroll_init, |data| {
    check_challenge(data);
    check_result(data);
    check_instance_id(data);
});

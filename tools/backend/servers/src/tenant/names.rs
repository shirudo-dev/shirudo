// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The form of what a tenant registers and enrollment reads back: the
//! node ID of a machine, and an AWS account with its regions, AMIs and
//! tags.

use crate::runtime::names::is_text;

/// As jobs/enroll-rows.py bounds a node ID, counted in bytes.
pub const NODE_ID_MAX: usize = 255;

pub fn is_node_id(s: &str) -> bool {
    is_text(s, NODE_ID_MAX)
}

/// `prefix` and `min` to `max` lowercase hex digits.
pub fn is_word(s: &str, prefix: &str, min: usize, max: usize) -> bool {
    s.strip_prefix(prefix).is_some_and(|rest| {
        (min..=max).contains(&rest.len())
            && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// `ami-` and 8 to 17 lowercase hex digits.
pub fn is_image_id(s: &str) -> bool {
    is_word(s, "ami-", 8, 17)
}

pub fn is_region(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// An AWS account ID: 12 digits.
pub fn is_account(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit())
}

/// A tag within the bounds EC2 puts on one.
pub fn is_tag(key: &str, value: &str) -> bool {
    is_text(key, 128) && value.len() <= 256 && !value.chars().any(char::is_control)
}

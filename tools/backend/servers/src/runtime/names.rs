// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The form of the names and texts every service stores: a tenant's
//! name, which each of them keys its records by, and a bounded text
//! without control characters.

/// A tenant's or a deployment group's name.
pub const NAME_MAX: usize = 63;

/// A tenant's or a deployment group's name: a lowercase letter or a
/// digit, then lowercase letters, digits, `.`, `_` and `-`, 63 bytes
/// at most.
pub fn is_name(s: &str) -> bool {
    let lower = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let bytes = s.as_bytes();
    bytes.first().is_some_and(lower)
        && bytes.len() <= NAME_MAX
        && bytes
            .iter()
            .all(|b| lower(b) || matches!(b, b'.' | b'_' | b'-'))
}

/// 1 to `max` bytes with no control character.
pub fn is_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_and_group_names() {
        for good in ["prod", "0", "prod-eu.west_1", &"g".repeat(63)] {
            assert!(is_name(good), "{good}");
        }
        for bad in [
            "",
            "Prod",
            ".prod",
            "-prod",
            "_prod",
            "pr od",
            "prod/eu",
            "pr\u{00f6}d",
            &"g".repeat(64),
        ] {
            assert!(!is_name(bad), "{bad:?}");
        }
    }
}

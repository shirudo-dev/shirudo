// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The form of an operator's name, and the name of the tenant made for
//! an account at its first login.

use crate::runtime::names::{is_name, is_text};

pub const OPERATOR_MAX: usize = 128;

/// The name of the tenant made for an account at its first login:
/// the provider's connector and the account's ID there, `github-583231`
/// for one. It never changes with the account's name, and no other
/// account gets it. None when the two do not make a tenant's name.
pub fn tenant_of(connector_id: &str, user_id: &str) -> Option<String> {
    let name = format!("{connector_id}-{user_id}");
    (!connector_id.is_empty() && !user_id.is_empty() && is_name(&name)).then_some(name)
}

/// An operator's name, the `sub` of a token: 1 to 128 bytes with no
/// control character.
pub fn is_operator(s: &str) -> bool {
    is_text(s, OPERATOR_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operators() {
        assert!(is_operator("alice@example.com"));
        assert!(is_operator("J\u{00fc}rgen, ops"));
        assert!(is_operator(&"o".repeat(128)));
        for bad in ["", "a\nb", "a\u{0007}", "a\u{009b}b", &"o".repeat(129)] {
            assert!(!is_operator(bad), "{bad:?}");
        }
    }
}

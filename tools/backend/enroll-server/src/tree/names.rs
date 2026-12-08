// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The form of every name and value the tree service stores. A tree's
//! values are held to what bpm tree sync takes, so that a node is never
//! answered with a tree it would refuse. Each rule accepts no more than
//! the C it names, and only printable ASCII.

/// BPM_MAX_NAME of util/bpm_oci.h, less the terminator.
pub const TREE_ID_MAX: usize = 127;
/// BPM_MAX_ENDPOINT of util/bpm_oci.h, less the terminator.
pub const ENDPOINT_MAX: usize = 511;
/// BPM_MAX_DIGEST of util/bpm_oci.h, less the terminator.
pub const REFERENCE_MAX: usize = 127;
/// A tenant's or a deployment group's name.
pub const NAME_MAX: usize = 63;
pub const OPERATOR_MAX: usize = 128;

/// A package name, as bpm_package_name_ok() takes it: a letter or a
/// digit, then letters, digits, `.`, `_` and `-`, 127 bytes at most.
pub fn is_tree_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.len() <= TREE_ID_MAX
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `oci://<host>[:<port>]/<repository>`, as bpm_oci_parse_tree_repo()
/// and bpm_oci_parse_endpoint() take it and endpoint_valid() of
/// util/tree_service.c reads it from an answer: no `?`, `#`, `@` or
/// `\`, no `..`, and a repository without `//` or `:`. A repository
/// that starts or ends with `/` passes the C and names nothing in a
/// registry, so it is refused here.
pub fn is_endpoint(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("oci://") else {
        return false;
    };
    if s.len() > ENDPOINT_MAX || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    if rest.contains(['?', '#', '@', '\\']) || rest.contains("..") {
        return false;
    }
    let Some((host, repository)) = rest.split_once('/') else {
        return false;
    };
    !host.is_empty()
        && !repository.is_empty()
        && !repository.starts_with('/')
        && !repository.ends_with('/')
        && !repository.contains("//")
        && !repository.contains(':')
}

/// A tag or a `sha256:` digest, as bpm_oci_url() takes a reference and
/// reference_valid() of util/tree_service.c reads it from an answer: no
/// `/`, `?`, `#` or `\` and no `..`, 127 bytes at most.
pub fn is_reference(s: &str) -> bool {
    (1..=REFERENCE_MAX).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_graphic())
        && !s.contains(['/', '?', '#', '\\'])
        && !s.contains("..")
}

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

/// 1 to `max` bytes with no control character.
pub fn is_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_ids() {
        for good in ["fleet-base", "a", "0", "Fleet_1.2-x", &"t".repeat(127)] {
            assert!(is_tree_id(good), "{good}");
        }
        for bad in [
            "",
            ".hidden",
            "-x",
            "_x",
            "a b",
            "a/b",
            "a:b",
            "fleet\n",
            "fl\u{00e9}et",
            &"t".repeat(128),
        ] {
            assert!(!is_tree_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn endpoints() {
        for good in [
            "oci://registry.example.com/shirudo/fleet-base",
            "oci://registry.example.com:5000/fleet-base",
            "oci://10.0.2.2:5000/a/b/c",
            "oci://[::1]:5000/fleet",
            "oci://h/r",
        ] {
            assert!(is_endpoint(good), "{good}");
        }
        for bad in [
            "",
            "oci://",
            "oci://host",
            "oci://host/",
            "oci:///repository",
            "https://host/repository",
            "OCI://host/repository",
            "oci://user@host/repository",
            "oci://host/repository?tag=x",
            "oci://host/repository#x",
            "oci://host/a/../b",
            "oci://ho..st/repository",
            "oci://host/a\\b",
            "oci://ho\\st/repository",
            "oci://host/a//b",
            "oci://host//a",
            "oci://host/a/",
            "oci://host/repository:tag",
            "oci://host/a b",
            "oci://host/a\tb",
            "oci://host/r\u{00e9}po",
            " oci://host/repository",
        ] {
            assert!(!is_endpoint(bad), "{bad:?}");
        }
        // 511 bytes pass and 512 do not, as in the C buffer.
        let longest = format!("oci://host/{}", "r".repeat(ENDPOINT_MAX - 11));
        assert_eq!(longest.len(), ENDPOINT_MAX);
        assert!(is_endpoint(&longest));
        assert!(!is_endpoint(&format!("{longest}r")));
    }

    #[test]
    fn references() {
        let digest = format!("sha256:{}", "0".repeat(64));
        for good in ["stable", "v1.2.3", "1", &digest, &"r".repeat(127)] {
            assert!(is_reference(good), "{good}");
        }
        for bad in [
            "",
            "a/b",
            "a?b",
            "a#b",
            "a..b",
            "..",
            "a\\b",
            "a b",
            "a\n",
            "\u{00e9}",
            &"r".repeat(128),
        ] {
            assert!(!is_reference(bad), "{bad:?}");
        }
    }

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

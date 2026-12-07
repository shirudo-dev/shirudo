// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The form of every name and value the upatch service stores. A
//! upatch's values are held to what bpm build and bpm push make, as
//! jobs/shields-rows.py holds them, so that a record names a package
//! bpm tree append can take. Each rule accepts no more than the C it
//! names, and only printable ASCII outside a description.

use crate::hex;
use crate::tree::names::{ENDPOINT_MAX, is_tree_id};

/// NAME_MAX, which upatch_name_valid() of util/upatch.c holds a name's
/// pin to.
pub const UPATCH_ID_MAX: usize = 255;
/// BPM_MAX_NAME of util/bpm_oci.h, less the terminator.
pub const VERSION_MAX: usize = 127;
/// TREE_STRING_MAX of util/bpm_tree.h, less the terminator.
pub const ADVISORY_MAX: usize = 255;
/// BPM_BUILD_MAX_FIXES of tools/shirudo-build/bpm.h.
pub const FIXES_MAX: usize = 16;
pub const DESCRIPTION_MAX: usize = 1024;
/// A selector as the catalog keeps it, without white space.
pub const SELECTOR_MAX: usize = 1024;
pub const REGISTRY_MAX: usize = 255;
pub const NAMESPACE_MAX: usize = 255;
/// The name of a tree the service publishes.
pub const PUBLICATION_ID_MAX: usize = 63;
/// TREE_MAX_ACCEPTS of util/bpm_tree.h.
pub const ACCEPTS_MAX: usize = 16;
/// TREE_MERGE_MAX_SOURCES of tools/shirudo-build/tree-merge.h.
pub const MERGE_MAX: usize = 16;
/// The tag the service publishes every tree at, which is the one bpm
/// tree create and bpm tree append write without --reference.
pub const TREE_REFERENCE: &str = "stable";

fn is_word(b: &u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

/// A upatch name, as upatch_name_valid() takes it: letters, digits,
/// `.`, `_` and `-`, not starting with `.`, and at most 255 bytes once
/// each `.` counts as two.
pub fn is_upatch_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    let dots = bytes.iter().filter(|b| **b == b'.').count();
    !bytes.is_empty()
        && bytes[0] != b'.'
        && bytes.len() + dots <= UPATCH_ID_MAX
        && bytes.iter().all(is_word)
}

/// A package name, as bpm_package_name_ok() takes it.
pub fn is_package(s: &str) -> bool {
    is_tree_id(s)
}

/// A package version, as bpm_version_ok() takes it and bpm_oci_url()
/// takes it for a tag: a letter or a digit, then letters, digits, `.`,
/// `_`, `+` and `-`, with no `..`, 127 bytes at most.
pub fn is_version(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.len() <= VERSION_MAX
        && bytes.iter().all(|b| is_word(b) || *b == b'+')
        && !s.contains("..")
}

/// `sha256:` and 64 lowercase hex digits.
pub fn is_digest(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|digest| hex::is_hex_of(digest, 32))
}

/// An advisory, in the characters BPM_FIX_ID_CHARS of
/// tools/shirudo-build/bpm.h names: 1 to 255 of letters, digits, `.`,
/// `_`, `:` and `-`.
pub fn is_advisory(s: &str) -> bool {
    (1..=ADVISORY_MAX).contains(&s.len()) && s.bytes().all(|b| is_word(&b) || b == b':')
}

/// At most 1024 bytes of text with no control character. It may be
/// empty.
pub fn is_description(s: &str) -> bool {
    s.len() <= DESCRIPTION_MAX && !s.chars().any(char::is_control)
}

/// A registry as a reference names it: a host name or an IPv4 address,
/// and a port when it has one.
pub fn is_registry(s: &str) -> bool {
    let (host, port) = match s.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (s, None),
    };
    let label = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-');
    !host.is_empty()
        && s.len() <= REGISTRY_MAX
        && host.bytes().all(label)
        && !host.contains("..")
        && port.is_none_or(|port| {
            (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit())
        })
}

/// One component of a repository's path: a letter or a digit, then
/// letters, digits, `.`, `_` and `-`, with no `..`.
fn is_component(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.iter().all(is_word)
        && !s.contains("..")
}

/// The part of a registry a tenant's packages and trees are under: one
/// or more components with `/` between them, 255 bytes at most.
pub fn is_namespace(s: &str) -> bool {
    s.len() <= NAMESPACE_MAX && s.split('/').all(is_component)
}

/// The name of a tree the service publishes, which is the tree's ID
/// and the last component of its repository: lowercase letters and
/// digits, with single `.`, `_` or `-` between them, 63 bytes at most.
/// Every such name is a tree ID bpm takes and a repository name any
/// registry takes.
pub fn is_publication_id(s: &str) -> bool {
    let mut after_separator = true;
    for b in s.bytes() {
        let separator = matches!(b, b'.' | b'_' | b'-');
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || separator) {
            return false;
        }
        if separator && after_separator {
            return false;
        }
        after_separator = separator;
    }
    !after_separator && s.len() <= PUBLICATION_ID_MAX
}

/// The repository a tenant's tree is published in: `trees/<tree-id>`
/// under the tenant's namespace.
pub fn tree_endpoint(registry: &str, namespace: &str, tree_id: &str) -> String {
    format!("{}{tree_id}", trees_under(registry, namespace))
}

/// How the endpoint of every tree of a tenant starts.
pub fn trees_under(registry: &str, namespace: &str) -> String {
    format!("oci://{registry}/{namespace}/trees/")
}

/// Where a package is published.
#[derive(Debug, PartialEq, Eq)]
pub struct Reference<'a> {
    pub registry: &'a str,
    /// The path under the registry, whose last component is the package.
    pub repository: &'a str,
    pub package: &'a str,
    pub version: &'a str,
}

impl<'a> Reference<'a> {
    /// Reads `oci://<registry>/<repository>:<version>`, as bpm push
    /// prints it. What comes before the version is an endpoint bpm tree
    /// append takes.
    pub fn parse(s: &'a str) -> Option<Reference<'a>> {
        let rest = s.strip_prefix("oci://")?;
        let (registry, path) = rest.split_once('/')?;
        let (repository, version) = path.rsplit_once(':')?;
        let package = repository.rsplit('/').next()?;
        let endpoint = s.len() - version.len() - 1;
        let ok = endpoint <= ENDPOINT_MAX
            && is_registry(registry)
            && repository.split('/').all(is_component)
            && is_package(package)
            && is_version(version);
        ok.then_some(Reference {
            registry,
            repository,
            package,
            version,
        })
    }

    /// Whether the package is on the registry, somewhere under the
    /// namespace.
    pub fn is_under(&self, registry: &str, namespace: &str) -> bool {
        self.registry == registry
            && self
                .repository
                .strip_prefix(namespace)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Whether one namespace is the other or holds it, so that a package
/// could be under both.
pub fn overlap(a: &str, b: &str) -> bool {
    let holds = |outer: &str, inner: &str| {
        inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    holds(a, b) || holds(b, a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upatch_ids() {
        for good in [
            "xfs-fix",
            "a",
            "_a",
            "-a",
            "CVE-2026-1.fix",
            &"s".repeat(255),
        ] {
            assert!(is_upatch_id(good), "{good}");
        }
        // 253 bytes with one dot pin to 254, with two dots to 255.
        assert!(is_upatch_id(&format!("a.{}", "s".repeat(252))));
        assert!(is_upatch_id(&format!("a..{}", "s".repeat(250))));
        for bad in [
            "",
            ".a",
            "a b",
            "a/b",
            "a:b",
            "a+b",
            "a\n",
            "fl\u{00e9}",
            &"s".repeat(256),
            &format!("a.{}", "s".repeat(253)),
        ] {
            assert!(!is_upatch_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn versions() {
        for good in [
            "1.0.0",
            "1.2.0-rc.1",
            "1.0.0+build_7",
            "7",
            &"1".repeat(127),
        ] {
            assert!(is_version(good), "{good}");
        }
        for bad in [
            "",
            ".1",
            "-1",
            "+1",
            "1.0 0",
            "1..0",
            "1/0",
            "1:0",
            "1\n",
            &"1".repeat(128),
        ] {
            assert!(!is_version(bad), "{bad:?}");
        }
    }

    #[test]
    fn digests() {
        let hex = "0123456789abcdef".repeat(4);
        assert!(is_digest(&format!("sha256:{hex}")));
        for bad in [
            hex.clone(),
            format!("sha512:{hex}"),
            format!("SHA256:{hex}"),
            format!("sha256:{}", hex.to_uppercase()),
            format!("sha256:{}", &hex[1..]),
            format!("sha256:{hex}0"),
            "sha256:".into(),
        ] {
            assert!(!is_digest(&bad), "{bad}");
        }
    }

    #[test]
    fn advisories_and_descriptions() {
        for good in ["CVE-2026-63984", "GHSA-x:1_2.3", &"A".repeat(255)] {
            assert!(is_advisory(good), "{good}");
        }
        for bad in ["", "A B", "A/B", "A\n", &"A".repeat(256)] {
            assert!(!is_advisory(bad), "{bad:?}");
        }
        assert!(is_description(""));
        assert!(is_description(
            "Counts RPL headers, CVE-2026-63984 \u{00e9}"
        ));
        assert!(is_description(&"d".repeat(1024)));
        assert!(!is_description(&"d".repeat(1025)));
        assert!(!is_description("two\nlines"));
        assert!(!is_description("bell\u{0007}"));
    }

    #[test]
    fn registries_and_namespaces() {
        for good in ["registry.example.com", "10.0.2.2:5000", "r", "localhost:1"] {
            assert!(is_registry(good), "{good}");
        }
        for bad in [
            "",
            ":5000",
            "host:",
            "host:port",
            "host:123456",
            "host:1:2",
            "[::1]:5000",
            "user@host",
            "host/path",
            "a..b",
            "h st",
            &"h".repeat(256),
        ] {
            assert!(!is_registry(bad), "{bad:?}");
        }
        for good in ["acme", "shirudo/acme", "a/b/c", "Acme_1.x-y"] {
            assert!(is_namespace(good), "{good}");
        }
        for bad in [
            "",
            "/acme",
            "acme/",
            "a//b",
            "a/../b",
            "a..b",
            ".a",
            "a:b",
            "a b",
            &"n".repeat(256),
        ] {
            assert!(!is_namespace(bad), "{bad:?}");
        }
    }

    #[test]
    fn references() {
        let reference =
            Reference::parse("oci://registry.example.com:5000/acme/upatches/xfs-fix:1.0.0");
        assert_eq!(
            reference,
            Some(Reference {
                registry: "registry.example.com:5000",
                repository: "acme/upatches/xfs-fix",
                package: "xfs-fix",
                version: "1.0.0",
            })
        );
        let reference = reference.unwrap();
        assert!(reference.is_under("registry.example.com:5000", "acme"));
        assert!(reference.is_under("registry.example.com:5000", "acme/upatches"));
        // The package itself is no namespace, and a name is no prefix.
        assert!(!reference.is_under("registry.example.com:5000", "acme/upatches/xfs-fix"));
        assert!(!reference.is_under("registry.example.com:5000", "ac"));
        assert!(!reference.is_under("registry.example.com", "acme"));
        assert!(!reference.is_under("registry.example.com:5000", "other"));

        let short = Reference::parse("oci://r/p:1").unwrap();
        assert_eq!((short.repository, short.package), ("p", "p"));
        for bad in [
            "",
            "oci://",
            "oci://r",
            "oci://r/p",
            "oci://r/p:",
            "oci://r/:1",
            "oci://r//p:1",
            "oci://r/a/:1",
            "oci://r/a/../p:1",
            "oci://r/p:1:2",
            "oci://r/p@sha256:00",
            "oci://user@r/p:1",
            "oci://r/p:1?x",
            "https://r/p:1",
            "OCI://r/p:1",
            "oci://r/p:1\n",
            "oci://r/.p:1",
        ] {
            assert_eq!(Reference::parse(bad), None, "{bad:?}");
        }
        // An endpoint of 511 bytes is one bpm tree append takes.
        let long = format!("oci://r/{}/p", "n".repeat(ENDPOINT_MAX - 10));
        assert_eq!(long.len(), ENDPOINT_MAX);
        assert!(Reference::parse(&format!("{long}:1")).is_some());
        assert!(Reference::parse(&format!("oci://r/n{}:1", &long[8..])).is_none());
    }

    #[test]
    fn publication_ids() {
        for good in ["qa-observe", "a", "0", "fleet.base_1-x", &"t".repeat(63)] {
            assert!(is_publication_id(good), "{good}");
            assert!(is_tree_id(good), "{good}");
        }
        for bad in [
            "",
            "Qa",
            "-qa",
            "qa-",
            ".qa",
            "qa.",
            "qa--observe",
            "qa..observe",
            "qa._observe",
            "qa/observe",
            "qa observe",
            "qa:1",
            "q\u{00e9}",
            &"t".repeat(64),
        ] {
            assert!(!is_publication_id(bad), "{bad:?}");
        }
        assert_eq!(
            tree_endpoint(
                "registry.example.com:5000",
                "customers/globex",
                "qa-observe"
            ),
            "oci://registry.example.com:5000/customers/globex/trees/qa-observe"
        );
        assert_eq!(trees_under("r", "acme"), "oci://r/acme/trees/");
    }

    #[test]
    fn namespaces_that_overlap() {
        assert!(overlap("acme", "acme"));
        assert!(overlap("acme", "acme/upatches"));
        assert!(overlap("acme/upatches", "acme"));
        assert!(!overlap("acme", "acme2"));
        assert!(!overlap("acme/a", "acme/b"));
    }
}

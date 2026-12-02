// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The upatch service's policy file: its limits, whose tokens it
//! takes, the registry it works on and what each tenant has there. It
//! is strict JSON. A key the service does not know refuses the file, so
//! a misspelled restriction is never read as no restriction.

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};

use super::names;
use crate::tree::names::is_name;
use crate::tree::policy::Tokens;
use crate::tree::strict::{self, Strict};

/// A policy file with a hundred tenants is under 16 KiB.
pub const POLICY_MAX: usize = 64 * 1024;
pub const TENANTS_MAX: usize = 1024;

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default, deserialize_with = "strict::object")]
    pub limits: Limits,
    #[serde(deserialize_with = "strict::object")]
    pub tokens: Tokens,
    /// The registry every upatch is published on: `<host>[:<port>]`.
    pub registry: String,
    /// The tenants the service serves, by the name a token carries.
    #[serde(deserialize_with = "tenants")]
    pub tenants: BTreeMap<String, Tenant>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Requests one source address may make at once.
    #[serde(default = "default_budget")]
    pub per_ip_burst: u32,
    /// Requests one source address regains each minute.
    #[serde(default = "default_budget")]
    pub per_ip_per_minute: u32,
}

/// Only operators call, and a run of tools/put-shields makes one call
/// per upatch.
fn default_budget() -> u32 {
    600
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            per_ip_burst: default_budget(),
            per_ip_per_minute: default_budget(),
        }
    }
}

/// What a tenant has on the registry.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Tenant {
    /// The path under the registry that holds the tenant's packages.
    pub namespace: String,
}

/// The tenants, refusing a name given twice. serde's own map would keep
/// the last one in silence.
fn tenants<'de, D>(d: D) -> Result<BTreeMap<String, Tenant>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Tenants;

    impl<'de> Visitor<'de> for Tenants {
        type Value = BTreeMap<String, Tenant>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("an object of tenants")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((name, tenant)) = map.next_entry::<String, Strict<Tenant>>()? {
                if out.insert(name.clone(), tenant.0).is_some() {
                    return Err(serde::de::Error::custom(format!(
                        "the tenant {name:?} is given twice"
                    )));
                }
            }
            Ok(out)
        }
    }

    d.deserialize_map(Tenants)
}

impl Policy {
    /// Reads and checks a policy file's bytes.
    pub fn parse(bytes: &[u8]) -> Result<Policy, String> {
        if bytes.len() > POLICY_MAX {
            return Err(format!("larger than {POLICY_MAX} bytes"));
        }
        let policy: Policy = strict::from_slice(bytes).map_err(|e| e.to_string())?;
        policy.check()?;
        Ok(policy)
    }

    fn check(&self) -> Result<(), String> {
        let limits = &self.limits;
        if limits.per_ip_burst == 0 || limits.per_ip_per_minute == 0 {
            return Err("limits.per_ip_burst and limits.per_ip_per_minute are at least 1".into());
        }
        self.tokens.check()?;
        if !names::is_registry(&self.registry) {
            return Err("registry is not <host>[:<port>]".into());
        }
        if self.tenants.is_empty() || self.tenants.len() > TENANTS_MAX {
            return Err(format!("tenants does not name 1 to {TENANTS_MAX} tenants"));
        }
        for (name, tenant) in &self.tenants {
            if !is_name(name) {
                return Err(format!(
                    "the tenant {name:?} is not a name of at most 63 bytes"
                ));
            }
            if !names::is_namespace(&tenant.namespace) {
                return Err(format!("tenants.{name}.namespace is not a repository path"));
            }
        }
        // What is under one tenant's namespace is under no other's.
        for (n, (a, first)) in self.tenants.iter().enumerate() {
            for (b, second) in self.tenants.iter().skip(n + 1) {
                if names::overlap(&first.namespace, &second.namespace) {
                    return Err(format!("the namespaces of the tenants {a} and {b} overlap"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r#"{"limits": {"per_ip_burst": 600, "per_ip_per_minute": 600},
 "tokens": {"issuer": "https://issuer.example", "audience": "shirudo-upatch",
            "keys_file": "/etc/upatch/keys.json", "max_lifetime_s": 3600, "leeway_s": 60},
 "registry": "registry.example.com",
 "tenants": {"acme": {"namespace": "acme"},
             "globex": {"namespace": "customers/globex"}}}"#;

    fn refused(doc: &str) -> String {
        Policy::parse(doc.as_bytes()).expect_err(doc)
    }

    fn with(from: &str, to: &str) -> String {
        assert!(DOC.contains(from), "{from}");
        DOC.replacen(from, to, 1)
    }

    #[test]
    fn the_documented_policy_parses() {
        let policy = Policy::parse(DOC.as_bytes()).unwrap();
        assert_eq!(policy.limits, Limits::default());
        assert_eq!(policy.tokens.audience, "shirudo-upatch");
        assert_eq!(policy.registry, "registry.example.com");
        assert_eq!(policy.tenants.len(), 2);
        assert_eq!(policy.tenants["acme"].namespace, "acme");
        assert_eq!(policy.tenants["globex"].namespace, "customers/globex");
    }

    #[test]
    fn what_is_left_out_takes_its_default() {
        let least = r#"{"tokens": {"issuer": "i", "audience": "a", "keys_file": "/k"},
            "registry": "r", "tenants": {"t": {"namespace": "n"}}}"#;
        let policy = Policy::parse(least.as_bytes()).unwrap();
        assert_eq!(policy.limits, Limits::default());
        assert_eq!(policy.tokens.max_lifetime_s, 3600);
        for (gone, named) in [
            (r#""registry": "r", "#, "registry"),
            (r#", "tenants": {"t": {"namespace": "n"}}"#, "tenants"),
            (
                r#""tokens": {"issuer": "i", "audience": "a", "keys_file": "/k"},"#,
                "tokens",
            ),
        ] {
            assert!(least.contains(gone), "{gone}");
            assert!(refused(&least.replacen(gone, "", 1)).contains(named));
        }
    }

    #[test]
    fn an_unknown_key_refuses_the_file() {
        assert!(refused(&with(r#""registry""#, r#""registries""#)).contains("registries"));
        assert!(refused(&with(r#""per_ip_burst": 600"#, r#""per_ip": 600"#)).contains("per_ip"));
        assert!(
            refused(&with(
                r#"{"namespace": "acme"}"#,
                r#"{"namespace": "acme", "keys": "/k"}"#
            ))
            .contains("keys")
        );
        assert!(refused(&with(r#""leeway_s": 60"#, r#""leeway": 60"#)).contains("leeway"));
    }

    #[test]
    fn a_key_given_twice_refuses_the_file() {
        assert!(
            refused(&with(
                r#""registry": "registry.example.com""#,
                r#""registry": "registry.example.com", "registry": "other""#
            ))
            .contains("duplicate")
        );
        assert!(
            refused(&with(
                r#""globex": {"namespace": "customers/globex"}"#,
                r#""acme": {"namespace": "other"}"#
            ))
            .contains("twice")
        );
        assert!(
            refused(&with(
                r#"{"namespace": "acme"}"#,
                r#"{"namespace": "acme", "namespace": "b"}"#
            ))
            .contains("duplicate")
        );
    }

    #[test]
    fn values_are_checked() {
        for (from, to) in [
            (r#""per_ip_burst": 600"#, r#""per_ip_burst": 0"#),
            (r#""per_ip_per_minute": 600"#, r#""per_ip_per_minute": 0"#),
            (r#""https://issuer.example""#, r#""""#),
            (r#""shirudo-upatch""#, r#""""#),
            (r#""/etc/upatch/keys.json""#, r#""keys.json""#),
            (r#""max_lifetime_s": 3600"#, r#""max_lifetime_s": 0"#),
            (r#""leeway_s": 60"#, r#""leeway_s": 301"#),
            (r#""registry.example.com""#, r#""""#),
            (
                r#""registry.example.com""#,
                r#""oci://registry.example.com""#,
            ),
            (
                r#""registry.example.com""#,
                r#""registry.example.com/acme""#,
            ),
            (r#""registry.example.com""#, r#"["registry.example.com"]"#),
            (r#""acme": {"#, r#""Acme": {"#),
            (r#""acme": {"#, r#""": {"#),
            (r#""namespace": "acme""#, r#""namespace": """#),
            (r#""namespace": "acme""#, r#""namespace": "/acme""#),
            (r#""namespace": "acme""#, r#""namespace": "acme/../globex""#),
            (r#""namespace": "acme""#, r#""namespace": null"#),
            (r#"{"namespace": "acme"}"#, r#"["acme"]"#),
            (r#"{"namespace": "acme"}"#, r#""acme""#),
        ] {
            refused(&with(from, to));
        }
        // No tenant, and tenants in a list.
        assert!(
            refused(&with(
                r#"{"acme": {"namespace": "acme"},
             "globex": {"namespace": "customers/globex"}}"#,
                "{}"
            ))
            .contains("tenants")
        );
        refused(&with(
            r#"{"acme": {"namespace": "acme"},
             "globex": {"namespace": "customers/globex"}}"#,
            r#"[{"namespace": "acme"}]"#,
        ));
        // Not JSON, trailing bytes, over the cap.
        refused("{");
        refused(&format!("{DOC} x"));
        refused(&format!("{DOC}{}", " ".repeat(POLICY_MAX)));
    }

    #[test]
    fn no_two_tenants_share_what_is_under_a_namespace() {
        for other in ["acme", "acme/upatches", "customers", "customers/globex"] {
            let doc = DOC.replacen(
                r#""globex": {"namespace": "customers/globex"}"#,
                &format!(
                    r#""globex": {{"namespace": "customers/globex"}}, "third": {{"namespace": "{other}"}}"#
                ),
                1,
            );
            assert!(refused(&doc).contains("overlap"), "{other}");
        }
        // A name that only starts as another does is apart from it.
        for other in ["acme2", "customers/globex2", "customers/initech", "a"] {
            let doc = DOC.replacen(
                r#""globex": {"namespace": "customers/globex"}"#,
                &format!(
                    r#""globex": {{"namespace": "customers/globex"}}, "third": {{"namespace": "{other}"}}"#
                ),
                1,
            );
            assert!(Policy::parse(doc.as_bytes()).is_ok(), "{other}");
        }
    }
}

// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The upatch service's policy file: its limits, whose tokens it
//! takes, the registry it works on and what each tenant has there. It
//! is strict JSON. A key the service does not know refuses the file, so
//! a misspelled restriction is never read as no restriction.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};

use super::names;
use super::proto::LIST_MAX;
use crate::names::{NAME_MAX, is_name};
use crate::operator::tokens::Tokens;
use crate::strict::{self, Strict};
use crate::tree::names::is_endpoint;
use crate::tree::proto::LIST_MAX as PUBLICATIONS_MAX;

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
    #[serde(default, deserialize_with = "tenants")]
    pub tenants: BTreeMap<String, Tenant>,
    /// What a tenant the policy does not name gets. Without it, such
    /// a tenant is not served.
    #[serde(default, deserialize_with = "provision")]
    pub provision: Option<Provision>,
}

/// Where the service puts the key and the packages of a tenant the
/// policy does not name: a tenant made at a login, which nobody wrote
/// into this file.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Provision {
    /// The directory under which each such tenant has its keys
    /// directory, by its name. The service makes the directory and the
    /// key in it.
    pub keys_root: String,
    /// The path under the registry under which each such tenant has
    /// its namespace, by its name.
    pub namespace_root: String,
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
    /// How long one run of shirudo may take: a publish fetches a
    /// package and pushes a publication.
    #[serde(default = "default_timeout")]
    pub command_timeout_s: u64,
    /// The upatches one answer to a list holds, at most LIST_MAX.
    #[serde(default = "default_upatches")]
    pub list_upatches: usize,
    /// The publications one answer to a list holds, at most the
    /// tree service's LIST_MAX.
    #[serde(default = "default_publications")]
    pub list_publications: usize,
}

fn default_upatches() -> usize {
    LIST_MAX
}

fn default_publications() -> usize {
    PUBLICATIONS_MAX
}

fn default_timeout() -> u64 {
    120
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
            command_timeout_s: default_timeout(),
            list_upatches: default_upatches(),
            list_publications: default_publications(),
        }
    }
}

/// What a tenant has on the registry, and the key its trees are signed
/// with.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Tenant {
    /// The path under the registry that holds the tenant's packages,
    /// and its trees under `trees/`.
    pub namespace: String,
    /// The keys directory bpm tree create and bpm tree append sign
    /// with: `signing_key.pem` and `cert.der`.
    pub keys_dir: String,
}

/// `provision` where it is given: an object, never null.
fn provision<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Provision>, D::Error> {
    strict::object(d).map(Some)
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
    /// What the tenant has: what the policy gives it by name, or a
    /// place of its own under `provision`. The second is true for a
    /// tenant whose keys the service makes.
    pub fn tenant(&self, name: &str) -> Option<(Cow<'_, Tenant>, bool)> {
        if let Some(tenant) = self.tenants.get(name) {
            return Some((Cow::Borrowed(tenant), false));
        }
        let provision = self.provision.as_ref()?;
        let tenant = Tenant {
            namespace: format!("{}/{name}", provision.namespace_root),
            keys_dir: format!("{}/{name}", provision.keys_root.trim_end_matches('/')),
        };
        // A tenant's name may hold `..`, which no repository path does.
        (is_name(name) && names::is_namespace(&tenant.namespace))
            .then_some((Cow::Owned(tenant), true))
    }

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
        if !(1..=900).contains(&limits.command_timeout_s) {
            return Err("limits.command_timeout_s is not from 1 to 900".into());
        }
        if !(1..=LIST_MAX).contains(&limits.list_upatches) {
            return Err(format!("limits.list_upatches is not from 1 to {LIST_MAX}"));
        }
        if !(1..=PUBLICATIONS_MAX).contains(&limits.list_publications) {
            return Err(format!(
                "limits.list_publications is not from 1 to {PUBLICATIONS_MAX}"
            ));
        }
        self.tokens.check()?;
        if !names::is_registry(&self.registry) {
            return Err("registry is not <host>[:<port>]".into());
        }
        if self.tenants.len() > TENANTS_MAX || (self.tenants.is_empty() && self.provision.is_none())
        {
            return Err(format!("tenants does not name 1 to {TENANTS_MAX} tenants"));
        }
        if let Some(provision) = &self.provision {
            if !provision.keys_root.starts_with('/') || provision.keys_root.contains('\0') {
                return Err("provision.keys_root is not an absolute path".into());
            }
            // The longest names a tenant and a tree may have still make
            // an endpoint.
            let longest = "t".repeat(NAME_MAX);
            let namespace = format!("{}/{longest}", provision.namespace_root);
            let tree = "t".repeat(names::PUBLICATION_ID_MAX);
            if !names::is_namespace(&namespace)
                || !is_endpoint(&names::tree_endpoint(&self.registry, &namespace, &tree))
            {
                return Err(
                    "provision.namespace_root is not a repository path with room for a tenant and a tree"
                        .into(),
                );
            }
            for (name, tenant) in &self.tenants {
                if names::overlap(&tenant.namespace, &provision.namespace_root) {
                    return Err(format!(
                        "the namespace of the tenant {name} and provision.namespace_root overlap"
                    ));
                }
            }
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
            // The longest name a tree may have still makes an endpoint.
            let longest = "t".repeat(names::PUBLICATION_ID_MAX);
            let endpoint = names::tree_endpoint(&self.registry, &tenant.namespace, &longest);
            if !is_endpoint(&endpoint) {
                return Err(format!(
                    "tenants.{name}.namespace leaves no room for a tree's name in an endpoint"
                ));
            }
            if !tenant.keys_dir.starts_with('/') || tenant.keys_dir.contains('\0') {
                return Err(format!("tenants.{name}.keys_dir is not an absolute path"));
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

    const TENANTS: &str = r#"{"acme": {"namespace": "acme", "keys_dir": "/etc/upatch/keys/acme"},
             "globex": {"namespace": "customers/globex", "keys_dir": "/etc/upatch/keys/globex"}}"#;

    fn doc() -> String {
        format!(
            r#"{{"limits": {{"per_ip_burst": 600, "per_ip_per_minute": 600,
            "command_timeout_s": 120}},
 "tokens": {{"issuer": "https://issuer.example", "audience": "shirudo-upatch",
            "keys_file": "/etc/upatch/keys.json", "max_lifetime_s": 3600, "leeway_s": 60}},
 "registry": "registry.example.com",
 "tenants": {TENANTS}}}"#
        )
    }

    fn refused(doc: &str) -> String {
        Policy::parse(doc.as_bytes()).expect_err(doc)
    }

    fn with(from: &str, to: &str) -> String {
        let doc = doc();
        assert!(doc.contains(from), "{from}");
        doc.replacen(from, to, 1)
    }

    /// The policy with a third tenant at a namespace.
    fn with_third(namespace: &str) -> String {
        with(
            r#""globex": {"#,
            &format!(r#""third": {{"namespace": "{namespace}", "keys_dir": "/k"}}, "globex": {{"#),
        )
    }

    #[test]
    fn the_documented_policy_parses() {
        let policy = Policy::parse(doc().as_bytes()).unwrap();
        assert_eq!(policy.limits, Limits::default());
        assert_eq!(policy.limits.command_timeout_s, 120);
        assert_eq!(policy.tokens.audience, "shirudo-upatch");
        assert_eq!(policy.registry, "registry.example.com");
        assert_eq!(policy.tenants.len(), 2);
        assert_eq!(policy.tenants["acme"].namespace, "acme");
        assert_eq!(policy.tenants["acme"].keys_dir, "/etc/upatch/keys/acme");
        assert_eq!(policy.tenants["globex"].namespace, "customers/globex");
    }

    #[test]
    fn what_is_left_out_takes_its_default() {
        let least = r#"{"tokens": {"issuer": "i", "audience": "a", "keys_file": "/k"},
            "registry": "r", "tenants": {"t": {"namespace": "n", "keys_dir": "/k"}}}"#;
        let policy = Policy::parse(least.as_bytes()).unwrap();
        assert_eq!(policy.limits, Limits::default());
        assert_eq!(policy.tokens.max_lifetime_s, 3600);
        for (gone, named) in [
            (r#""registry": "r", "#, "registry"),
            (
                r#", "tenants": {"t": {"namespace": "n", "keys_dir": "/k"}}"#,
                "tenants",
            ),
            (
                r#""tokens": {"issuer": "i", "audience": "a", "keys_file": "/k"},"#,
                "tokens",
            ),
            (r#""namespace": "n", "#, "namespace"),
            (r#", "keys_dir": "/k""#, "keys_dir"),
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
                r#""keys_dir": "/etc/upatch/keys/acme""#,
                r#""keys_dir": "/etc/upatch/keys/acme", "signing_key": "/k""#
            ))
            .contains("signing_key")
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
        assert!(refused(&with(r#""globex": {"#, r#""acme": {"#)).contains("twice"));
        assert!(
            refused(&with(
                r#"{"namespace": "acme","#,
                r#"{"namespace": "acme", "namespace": "b","#
            ))
            .contains("duplicate")
        );
    }

    #[test]
    fn values_are_checked() {
        let acme = r#"{"namespace": "acme", "keys_dir": "/etc/upatch/keys/acme"}"#;
        for (from, to) in [
            (r#""per_ip_burst": 600"#, r#""per_ip_burst": 0"#),
            (r#""per_ip_per_minute": 600"#, r#""per_ip_per_minute": 0"#),
            (r#""command_timeout_s": 120"#, r#""command_timeout_s": 0"#),
            (r#""command_timeout_s": 120"#, r#""command_timeout_s": 901"#),
            (r#""command_timeout_s": 120"#, r#""list_upatches": 0"#),
            (r#""command_timeout_s": 120"#, r#""list_upatches": 65"#),
            (r#""command_timeout_s": 120"#, r#""list_publications": 0"#),
            (r#""command_timeout_s": 120"#, r#""list_publications": 257"#),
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
            (
                r#""keys_dir": "/etc/upatch/keys/acme""#,
                r#""keys_dir": "keys/acme""#,
            ),
            (
                r#""keys_dir": "/etc/upatch/keys/acme""#,
                r#""keys_dir": """#,
            ),
            (acme, r#"{"namespace": "acme"}"#),
            (acme, r#"["acme", "/etc/upatch/keys/acme"]"#),
            (acme, r#""acme""#),
        ] {
            refused(&with(from, to));
        }
        // No tenant, and tenants in a list.
        assert!(refused(&with(TENANTS, "{}")).contains("tenants"));
        refused(&with(TENANTS, &format!("[{acme}]")));
        // The bounds themselves pass.
        for (from, to) in [
            (r#""command_timeout_s": 120"#, r#""command_timeout_s": 1"#),
            (r#""command_timeout_s": 120"#, r#""command_timeout_s": 900"#),
        ] {
            assert!(Policy::parse(with(from, to).as_bytes()).is_ok(), "{to}");
        }
        // Not JSON, trailing bytes, over the cap.
        let doc = doc();
        refused("{");
        refused(&format!("{doc} x"));
        refused(&format!("{doc}{}", " ".repeat(POLICY_MAX)));
    }

    #[test]
    fn a_namespace_leaves_room_for_the_name_of_a_tree() {
        // oci://<registry>/<namespace>/trees/<63 bytes> in 511 bytes:
        // beside a registry of 255 bytes, a namespace of 179.
        let room = 511 - "oci:////trees/".len() - 255 - 63;
        assert_eq!(room, 179);
        let at = |length: usize| {
            let registry = format!(r#""registry": "{}""#, "r".repeat(255));
            let namespace = format!(r#""namespace": "{}""#, "n".repeat(length));
            with(r#""namespace": "acme""#, &namespace).replacen(
                r#""registry": "registry.example.com""#,
                &registry,
                1,
            )
        };
        assert!(Policy::parse(at(room).as_bytes()).is_ok());
        assert!(refused(&at(room + 1)).contains("no room"));
    }

    fn provisioning(keys_root: &str, namespace_root: &str) -> String {
        with(
            r#""registry""#,
            &format!(
                r#""provision": {{"keys_root": "{keys_root}", "namespace_root": "{namespace_root}"}},
                "registry""#
            ),
        )
    }

    #[test]
    fn a_tenant_the_policy_does_not_name_has_a_place_under_provision() {
        let policy = Policy::parse(doc().as_bytes()).unwrap();
        assert!(policy.tenant("initech").is_none());
        let (named, made) = policy.tenant("acme").unwrap();
        assert_eq!((named.namespace.as_str(), made), ("acme", false));

        let policy = Policy::parse(provisioning("/var/keys/", "tenants").as_bytes()).unwrap();
        let (named, made) = policy.tenant("acme").unwrap();
        assert_eq!((named.namespace.as_str(), made), ("acme", false));
        let (tenant, made) = policy.tenant("github-1001").unwrap();
        assert!(made);
        assert_eq!(tenant.namespace, "tenants/github-1001");
        assert_eq!(tenant.keys_dir, "/var/keys/github-1001");
        // No name leaves the keys root or makes a path no registry has.
        for name in ["", "..", "a..b", "a/b", "../acme", ".hidden", "A"] {
            assert!(policy.tenant(name).is_none(), "{name}");
        }

        let alone = r#"{"tokens": {"issuer": "i", "audience": "a", "keys_file": "/k"},
            "registry": "r", "provision": {"keys_root": "/k", "namespace_root": "n"}}"#;
        assert!(Policy::parse(alone.as_bytes()).unwrap().tenants.is_empty());
    }

    #[test]
    fn what_provision_names_is_checked() {
        for (keys_root, namespace_root, why) in [
            ("keys", "tenants", "keys_root is not an absolute path"),
            ("/keys", "", "namespace_root is not a repository path"),
            (
                "/keys",
                "/tenants",
                "namespace_root is not a repository path",
            ),
            ("/keys", "a/../b", "namespace_root is not a repository path"),
            ("/keys", "acme", "overlap"),
            ("/keys", "customers", "overlap"),
            ("/keys", "acme/made", "overlap"),
        ] {
            let said = refused(&provisioning(keys_root, namespace_root));
            assert!(said.contains(why), "{namespace_root}: {said}");
        }
        let long = "n".repeat(250);
        assert!(refused(&provisioning("/keys", &long)).contains("with room for"));
        for not_one in ["null", r#"["/k", "n"]"#] {
            let given = format!(r#""provision": {not_one}, "registry""#);
            assert!(
                refused(&with(r#""registry""#, &given)).contains("an object"),
                "{not_one}"
            );
        }
        let unknown =
            r#""provision": {"keys_root": "/k", "namespace_root": "n", "x": 1}, "registry""#;
        assert!(refused(&with(r#""registry""#, unknown)).contains("x"));
    }

    #[test]
    fn no_two_tenants_share_what_is_under_a_namespace() {
        for other in ["acme", "acme/upatches", "customers", "customers/globex"] {
            assert!(refused(&with_third(other)).contains("overlap"), "{other}");
        }
        // A name that only starts as another does is apart from it.
        for other in ["acme2", "customers/globex2", "customers/initech", "a"] {
            assert!(
                Policy::parse(with_third(other).as_bytes()).is_ok(),
                "{other}"
            );
        }
    }
}

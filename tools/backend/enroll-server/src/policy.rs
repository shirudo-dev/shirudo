// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The policy file: which instances and which endorsement keys may
//! enroll, and under what name. It is strict JSON. A key the service
//! does not know refuses the file, so a misspelled restriction is never
//! read as no restriction.

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};

use crate::{hex, tpm};

/// A policy file is small. An inventory of 100,000 keys is about 10 MiB.
pub const POLICY_MAX: usize = 32 * 1024 * 1024;

/// A source is sealed into every session token, which holds at most
/// 1 KiB, so it gets less room than the 255 characters jobs/enroll-put
/// takes.
pub const SOURCE_MAX: usize = 128;

/// As jobs/enroll-rows.py bounds a node ID, counted in bytes.
pub const NODE_ID_MAX: usize = 255;

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// How long a node has to answer a challenge.
    #[serde(default = "default_ttl")]
    pub challenge_ttl_s: u64,
    /// Pins for shirudo attest verify that gate enrollment on a known
    /// boot state.
    #[serde(default)]
    pub expect: Option<Expect>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub aws: Option<Aws>,
    #[serde(default)]
    pub tpm: Option<Tpm>,
}

fn default_ttl() -> u64 {
    600
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Requests one source address may make at once.
    #[serde(default = "default_burst")]
    pub per_ip_burst: u32,
    /// Requests one source address regains each minute.
    #[serde(default = "default_per_minute")]
    pub per_ip_per_minute: u32,
    /// shirudo commands that may run at once.
    #[serde(default = "default_commands")]
    pub commands: u32,
}

fn default_burst() -> u32 {
    10
}

fn default_per_minute() -> u32 {
    10
}

fn default_commands() -> u32 {
    4
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            per_ip_burst: default_burst(),
            per_ip_per_minute: default_per_minute(),
            commands: default_commands(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    /// PCR number to the value the quote must carry.
    #[serde(default, deserialize_with = "unique_map")]
    pub pcrs: BTreeMap<String, String>,
    /// PCR number to the value the register was bound under.
    #[serde(default, deserialize_with = "unique_map")]
    pub bind_pcrs: BTreeMap<String, String>,
    #[serde(default)]
    pub config_root: Option<String>,
    #[serde(default)]
    pub config_pcr: Option<u8>,
    #[serde(default)]
    pub config_nvpcr: Option<String>,
    #[serde(default)]
    pub require_initrd: bool,
    #[serde(default)]
    pub strict_anchor: bool,
    #[serde(default)]
    pub allow_runtime_events: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
pub enum NodeIdFrom {
    /// The node is named after its instance ID.
    #[serde(rename = "instance-id")]
    InstanceId,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Aws {
    pub source: String,
    /// The accounts an instance may belong to. The service sees one
    /// account, its role's, so this asserts which one that is.
    pub accounts: Vec<String>,
    /// Tried in order until one knows the instance.
    pub regions: Vec<String>,
    /// null accepts any AMI.
    pub image_ids: Option<Vec<String>>,
    #[serde(deserialize_with = "unique_map")]
    pub require_tags: BTreeMap<String, String>,
    pub node_id: NodeIdFrom,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Tpm {
    pub source: String,
    /// PEM issuers an endorsement certificate must chain to.
    pub ek_ca: String,
    /// Endorsement key name to node ID: the machines that are ours.
    #[serde(deserialize_with = "unique_map")]
    pub inventory: BTreeMap<String, String>,
}

/// A JSON object read as a map, refusing a key given twice. serde's own
/// map would keep the last one in silence.
fn unique_map<'de, D>(d: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Unique(PhantomData<()>);

    impl<'de> Visitor<'de> for Unique {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("an object of strings")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, String>()? {
                if out.contains_key(&key) {
                    return Err(serde::de::Error::custom(format!(
                        "the key {key:?} is given twice"
                    )));
                }
                out.insert(key, value);
            }
            Ok(out)
        }
    }

    d.deserialize_map(Unique(PhantomData))
}

/// 1 to `max` bytes with no control character.
fn is_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

pub fn is_node_id(s: &str) -> bool {
    is_text(s, NODE_ID_MAX)
}

fn is_word(s: &str, prefix: &str, min: usize, max: usize) -> bool {
    s.strip_prefix(prefix).is_some_and(|rest| {
        (min..=max).contains(&rest.len())
            && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// `i-` and 8 to 17 lowercase hex digits.
pub fn is_instance_id(s: &str) -> bool {
    is_word(s, "i-", 8, 17)
}

fn is_image_id(s: &str) -> bool {
    is_word(s, "ami-", 8, 17)
}

fn is_region(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn check_pcrs(what: &str, pcrs: &BTreeMap<String, String>) -> Result<(), String> {
    for (index, value) in pcrs {
        let number = index.parse::<u8>().ok().filter(|n| *n < 24);
        // One spelling per PCR, so 7 and 07 cannot both be given.
        if number.map(|n| n.to_string()) != Some(index.clone()) {
            return Err(format!(
                "expect.{what}: {index:?} is not a PCR from 0 to 23"
            ));
        }
        if !hex::is_hex_of(value, 32) {
            return Err(format!(
                "expect.{what}.{index} is not 64 lowercase hex digits"
            ));
        }
    }
    Ok(())
}

impl Expect {
    fn check(&self) -> Result<(), String> {
        check_pcrs("pcrs", &self.pcrs)?;
        check_pcrs("bind_pcrs", &self.bind_pcrs)?;
        if let Some(root) = &self.config_root
            && !hex::is_hex_of(root, 32)
        {
            return Err("expect.config_root is not 64 lowercase hex digits".into());
        }
        if let Some(name) = &self.config_nvpcr
            && !hex::is_hex_of(name, 34)
        {
            return Err("expect.config_nvpcr is not 68 lowercase hex digits".into());
        }
        match self.config_pcr {
            Some(9) | Some(11) | Some(16..) => {
                return Err(
                    "expect.config_pcr is not a PCR from 0 to 15 other than 9 and 11".into(),
                );
            }
            _ => {}
        }
        if self.config_pcr.is_some() && self.config_nvpcr.is_some() {
            return Err("expect.config_pcr and expect.config_nvpcr exclude each other".into());
        }
        if self.config_root.is_some() && self.config_pcr.is_none() && self.config_nvpcr.is_none() {
            return Err("expect.config_root needs expect.config_pcr or expect.config_nvpcr".into());
        }
        Ok(())
    }

    /// The options of shirudo attest verify these pins stand for.
    pub fn verify_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        for (index, value) in &self.pcrs {
            args.push("--expect-pcr".into());
            args.push(format!("{index}={value}"));
        }
        for (index, value) in &self.bind_pcrs {
            args.push("--expect-bind-pcr".into());
            args.push(format!("{index}={value}"));
        }
        if let Some(root) = &self.config_root {
            args.push("--expect-config-root".into());
            args.push(root.clone());
        }
        if let Some(pcr) = self.config_pcr {
            args.push("--expect-config-pcr".into());
            args.push(pcr.to_string());
        }
        if let Some(name) = &self.config_nvpcr {
            args.push("--expect-config-nvpcr".into());
            args.push(name.clone());
        }
        if self.require_initrd {
            args.push("--require-initrd".into());
        }
        if self.strict_anchor {
            args.push("--strict-anchor".into());
        }
        if self.allow_runtime_events {
            args.push("--allow-runtime-events".into());
        }
        args
    }
}

fn check_source(provider: &str, source: &str) -> Result<(), String> {
    if is_text(source, SOURCE_MAX) {
        Ok(())
    } else {
        Err(format!(
            "{provider}.source is not 1 to {SOURCE_MAX} bytes with no control character"
        ))
    }
}

fn has_duplicate(list: &[String]) -> bool {
    list.iter()
        .enumerate()
        .any(|(n, item)| list[..n].contains(item))
}

impl Aws {
    fn check(&self) -> Result<(), String> {
        check_source("aws", &self.source)?;
        if self.accounts.is_empty() || has_duplicate(&self.accounts) {
            return Err("aws.accounts is empty or names an account twice".into());
        }
        for account in &self.accounts {
            if account.len() != 12 || !account.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("aws.accounts: {account:?} is not 12 digits"));
            }
        }
        if self.regions.is_empty() || has_duplicate(&self.regions) {
            return Err("aws.regions is empty or names a region twice".into());
        }
        for region in &self.regions {
            if !is_region(region) {
                return Err(format!("aws.regions: {region:?} is not a region name"));
            }
        }
        if let Some(images) = &self.image_ids {
            // An empty list would refuse every instance: say null or name one.
            if images.is_empty() {
                return Err("aws.image_ids is empty; give null to accept any image".into());
            }
            for image in images {
                if !is_image_id(image) {
                    return Err(format!("aws.image_ids: {image:?} is not an AMI ID"));
                }
            }
        }
        for (key, value) in &self.require_tags {
            // The bounds EC2 puts on a tag.
            if !is_text(key, 128) || value.len() > 256 || value.chars().any(char::is_control) {
                return Err(format!(
                    "aws.require_tags: {key:?} is not a tag EC2 can hold"
                ));
            }
        }
        Ok(())
    }
}

impl Tpm {
    fn check(&self) -> Result<(), String> {
        check_source("tpm", &self.source)?;
        if self.ek_ca.is_empty() || self.ek_ca.contains('\0') {
            return Err("tpm.ek_ca names no file".into());
        }
        // A leading dash would read as an option of shirudo attest.
        if !self.ek_ca.starts_with('/') {
            return Err("tpm.ek_ca is not an absolute path".into());
        }
        for (name, node_id) in &self.inventory {
            if !tpm::is_name(name) {
                return Err(format!(
                    "tpm.inventory: {name:?} is not 000b and 64 lowercase hex digits"
                ));
            }
            if !is_node_id(node_id) {
                return Err(format!(
                    "tpm.inventory: the node ID of {name} is not 1 to {NODE_ID_MAX} bytes with no control character"
                ));
            }
        }
        Ok(())
    }
}

impl Policy {
    /// Reads and checks a policy file's bytes.
    pub fn parse(bytes: &[u8]) -> Result<Policy, String> {
        if bytes.len() > POLICY_MAX {
            return Err(format!("larger than {POLICY_MAX} bytes"));
        }
        let policy: Policy = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        policy.check()?;
        Ok(policy)
    }

    fn check(&self) -> Result<(), String> {
        if !(1..=3600).contains(&self.challenge_ttl_s) {
            return Err("challenge_ttl_s is not from 1 to 3600".into());
        }
        let limits = &self.limits;
        if limits.per_ip_burst == 0 || limits.per_ip_per_minute == 0 {
            return Err("limits.per_ip_burst and limits.per_ip_per_minute are at least 1".into());
        }
        if !(1..=256).contains(&limits.commands) {
            return Err("limits.commands is not from 1 to 256".into());
        }
        if let Some(expect) = &self.expect {
            expect.check()?;
        }
        if self.aws.is_none() && self.tpm.is_none() {
            return Err("configures neither the aws nor the tpm provider".into());
        }
        if let Some(aws) = &self.aws {
            aws.check()?;
        }
        if let Some(tpm) = &self.tpm {
            tpm.check()?;
        }
        Ok(())
    }
}

impl Tpm {
    /// The node an endorsement key belongs to, when it is one of ours.
    pub fn node_of(&self, ek_name: &str) -> Option<&str> {
        self.inventory.get(ek_name).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r#"{"challenge_ttl_s": 600,
 "expect": null,
 "aws": {"source": "aws:123456789012", "accounts": ["123456789012"],
         "regions": ["eu-central-1"], "image_ids": null,
         "require_tags": {"shirudo:group": "prod-eu"}, "node_id": "instance-id"},
 "tpm": {"source": "inventory:dc1", "ek_ca": "/etc/enroll/ek-ca.pem",
         "inventory": {"000b5df95df95df95df95df95df95df95df95df95df95df95df95df95df95df95df9": "rack3-node07"}}}"#;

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
        assert_eq!(policy.challenge_ttl_s, 600);
        assert_eq!(policy.limits, Limits::default());
        let aws = policy.aws.unwrap();
        assert_eq!(aws.regions, ["eu-central-1"]);
        assert_eq!(aws.image_ids, None);
        assert_eq!(aws.require_tags["shirudo:group"], "prod-eu");
        let tpm = policy.tpm.unwrap();
        assert_eq!(tpm.inventory.len(), 1);
    }

    #[test]
    fn one_provider_is_enough_and_none_is_refused() {
        let tpm_only = r#"{"tpm": {"source": "s", "ek_ca": "/ca.pem", "inventory": {}}}"#;
        let policy = Policy::parse(tpm_only.as_bytes()).unwrap();
        assert!(policy.aws.is_none());
        assert_eq!(policy.challenge_ttl_s, 600);
        assert!(refused("{}").contains("neither"));
        assert!(refused(r#"{"aws": null, "tpm": null}"#).contains("neither"));
    }

    #[test]
    fn an_unknown_key_refuses_the_file() {
        assert!(refused(&with(r#""expect": null"#, r#""expect": null, "ttl": 5"#)).contains("ttl"));
        assert!(
            refused(&with(
                r#""image_ids": null"#,
                r#""image_ids": null, "require_tag": {}"#
            ))
            .contains("require_tag")
        );
        assert!(refused(&with(r#""ek_ca""#, r#""ek_cas": [], "ek_ca""#)).contains("ek_cas"));
        assert!(refused(&with(r#""expect": null"#, r#""expect": {"pcr": {}}"#)).contains("pcr"));
        assert!(
            refused(&with(r#""expect": null"#, r#""limits": {"per_ip": 1}"#)).contains("per_ip")
        );
    }

    #[test]
    fn a_key_given_twice_refuses_the_file() {
        assert!(
            refused(&with(
                r#""expect": null,"#,
                r#""expect": null, "expect": null,"#
            ))
            .contains("duplicate")
        );
        let twice = with(
            r#""inventory": {"#,
            r#""inventory": {"000b5df95df95df95df95df95df95df95df95df95df95df95df95df95df95df95df9": "other", "#,
        );
        assert!(refused(&twice).contains("twice"));
        assert!(
            refused(&with(
                r#"{"shirudo:group": "prod-eu"}"#,
                r#"{"a": "1", "a": "2"}"#
            ))
            .contains("twice")
        );
    }

    #[test]
    fn values_are_checked() {
        for (from, to) in [
            (r#""challenge_ttl_s": 600"#, r#""challenge_ttl_s": 0"#),
            (r#""challenge_ttl_s": 600"#, r#""challenge_ttl_s": 3601"#),
            (r#""challenge_ttl_s": 600"#, r#""challenge_ttl_s": "600""#),
            (r#""aws:123456789012""#, r#""""#),
            (r#""aws:123456789012""#, r#""a\u0007""#),
            (r#"["123456789012"]"#, r#"[]"#),
            (r#"["123456789012"]"#, r#"["12345678901"]"#),
            (r#"["123456789012"]"#, r#"["123456789012", "123456789012"]"#),
            (r#"["eu-central-1"]"#, r#"[]"#),
            (r#"["eu-central-1"]"#, r#"["EU-central-1"]"#),
            (r#"["eu-central-1"]"#, r#"["eu-central-1", "eu-central-1"]"#),
            (r#""image_ids": null"#, r#""image_ids": []"#),
            (r#""image_ids": null"#, r#""image_ids": ["ami-xyz"]"#),
            (r#""instance-id""#, r#""tag:Name""#),
            (r#""/etc/enroll/ek-ca.pem""#, r#""""#),
            (r#""/etc/enroll/ek-ca.pem""#, r#""--trust-presented-ek""#),
            (r#""000b5df9"#, r#""000B5df9"#),
            (r#""000b5df9"#, r#""5df9"#),
            (r#""rack3-node07""#, r#""""#),
            (r#""rack3-node07""#, r#""a\nb""#),
            (r#""expect": null"#, r#""limits": {"commands": 0}"#),
            (r#""expect": null"#, r#""limits": {"per_ip_burst": 0}"#),
            (r#""expect": null"#, r#""expect": {"pcrs": {"24": "00"}}"#),
            (r#""expect": null"#, r#""expect": {"pcrs": {"07": "00"}}"#),
            (r#""expect": null"#, r#""expect": {"pcrs": {"7": "00"}}"#),
            (r#""expect": null"#, r#""expect": {"config_pcr": 9}"#),
            (r#""expect": null"#, r#""expect": {"config_root": "00"}"#),
        ] {
            refused(&with(from, to));
        }
        // A missing required key.
        refused(&with(r#""node_id": "instance-id""#, r#""image_ids": null"#));
        refused(&with(r#""source": "inventory:dc1", "#, ""));
        // A source longer than a session token has room for.
        let long = format!("\"{}\"", "s".repeat(SOURCE_MAX + 1));
        refused(&with(r#""inventory:dc1""#, &long));
        let node = format!("\"{}\"", "n".repeat(NODE_ID_MAX + 1));
        refused(&with(r#""rack3-node07""#, &node));
        // Not JSON, trailing bytes.
        refused("{");
        refused(&format!("{DOC} x"));
    }

    #[test]
    fn expect_pins_become_verify_options() {
        let root = "ab".repeat(32);
        let doc = with(
            r#""expect": null"#,
            &format!(
                r#""expect": {{"pcrs": {{"7": "{root}"}}, "bind_pcrs": {{"11": "{root}"}},
                   "config_root": "{root}", "config_pcr": 12, "require_initrd": true}}"#
            ),
        );
        let policy = Policy::parse(doc.as_bytes()).unwrap();
        assert_eq!(
            policy.expect.unwrap().verify_args(),
            [
                "--expect-pcr",
                &format!("7={root}"),
                "--expect-bind-pcr",
                &format!("11={root}"),
                "--expect-config-root",
                &root,
                "--expect-config-pcr",
                "12",
                "--require-initrd",
            ]
        );
    }

    #[test]
    fn the_inventory_names_our_keys_only() {
        let policy = Policy::parse(DOC.as_bytes()).unwrap();
        let tpm = policy.tpm.unwrap();
        let ours = format!("000b{}", "5df9".repeat(16));
        assert_eq!(tpm.node_of(&ours), Some("rack3-node07"));
        assert_eq!(tpm.node_of(&format!("000b{}", "0".repeat(64))), None);
        assert_eq!(tpm.node_of(""), None);
    }

    #[test]
    fn instance_ids() {
        assert!(is_instance_id("i-0123456789abcdef0"));
        assert!(is_instance_id("i-01234567"));
        for bad in [
            "i-0123456",
            "i-0123456789abcdef01",
            "i-0123456G",
            "0123456789",
            "I-01234567",
            "i-01234567 ",
        ] {
            assert!(!is_instance_id(bad), "{bad}");
        }
    }
}

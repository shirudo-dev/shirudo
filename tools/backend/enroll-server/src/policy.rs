// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The policy file: which instances and which endorsement keys may
//! enroll, under what name and into which tenant. It is strict JSON. A
//! key the service does not know refuses the file, so a misspelled
//! restriction is never read as no restriction.

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::hex;
use crate::tree::names::{is_name, is_text};

/// A policy file is small. An inventory of 100,000 keys is about 10 MiB.
pub const POLICY_MAX: usize = 32 * 1024 * 1024;

/// A source is sealed into every session token, which holds at most
/// 1 KiB, so it gets less room than the 255 characters jobs/enroll-put
/// takes.
pub const SOURCE_MAX: usize = 128;

/// As jobs/enroll-rows.py bounds a node ID, counted in bytes.
pub const NODE_ID_MAX: usize = 255;

/// As the upatch service bounds its tenants.
pub const TENANTS_MAX: usize = 1024;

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
    pub aws_roles: Option<AwsRoles>,
    #[serde(default)]
    pub tpm: Option<Tpm>,
    /// The tenants a node may enroll into, by name. A node names its
    /// tenant with the tenant's token.
    #[serde(deserialize_with = "unique_map")]
    pub tenants: BTreeMap<String, Tenant>,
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

/// Present, the service enrolls an instance of an AWS account its
/// tenant registered in shirudo.tenant_aws_accounts, through the role
/// the tenant made for it there.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AwsRoles {
    /// The partition the roles are in: one a service, since its own
    /// credentials are of one.
    #[serde(default = "default_partition")]
    pub partition: String,
    /// What a tenant's CloudTrail shows the service's sessions as.
    #[serde(default = "default_session_name")]
    pub session_name: String,
}

fn default_partition() -> String {
    "aws".into()
}

fn default_session_name() -> String {
    "shirudo-enroll".into()
}

const PARTITIONS: [&str; 3] = ["aws", "aws-us-gov", "aws-cn"];

impl AwsRoles {
    fn check(&self) -> Result<(), String> {
        if !PARTITIONS.contains(&self.partition.as_str()) {
            return Err("aws_roles.partition is not aws, aws-us-gov or aws-cn".into());
        }
        let name = self.session_name.as_bytes();
        if !(2..=64).contains(&name.len())
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(b))
        {
            return Err("aws_roles.session_name is not 2 to 64 of [A-Za-z0-9+=,.@_-]".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Tpm {
    /// PEM issuers an endorsement certificate must chain to. Whose a
    /// machine is comes from shirudo.tenant_machines, where its tenant
    /// claims the key.
    pub ek_ca: String,
}

/// A tenant: the tokens its nodes present and the accounts whose
/// instances it may enroll. A node is admitted into a tenant only when
/// its token is one of the tenant's and its instance is of one of
/// these accounts, or the tenant claims its endorsement key, so a
/// token that leaks does not bring another tenant's machine in.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Tenant {
    /// The SHA-256 of each token the file gives the tenant, in
    /// lowercase hex. Two while a token is replaced, and none for a
    /// tenant whose tokens are all in shirudo.tenant_tokens.
    #[serde(default)]
    pub tokens: Vec<String>,
    /// The accounts of aws.accounts whose instances are this tenant's.
    #[serde(default)]
    pub aws_accounts: Vec<String>,
}

/// A JSON object read as a map, refusing a key given twice. serde's own
/// map would keep the last one in silence.
pub(crate) fn unique_map<'de, D, V>(d: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct Unique<V>(PhantomData<V>);

    impl<'de, V: Deserialize<'de>> Visitor<'de> for Unique<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, V>()? {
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
            if !is_account(account) {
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
            if !is_tag(key, value) {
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
        if self.ek_ca.is_empty() || self.ek_ca.contains('\0') {
            return Err("tpm.ek_ca names no file".into());
        }
        // A leading dash would read as an option of shirudo attest.
        if !self.ek_ca.starts_with('/') {
            return Err("tpm.ek_ca is not an absolute path".into());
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
        if self.aws.is_none() && self.aws_roles.is_none() && self.tpm.is_none() {
            return Err("configures neither aws, aws_roles nor the tpm provider".into());
        }
        if let Some(aws) = &self.aws {
            aws.check()?;
        }
        if let Some(roles) = &self.aws_roles {
            roles.check()?;
        }
        if let Some(tpm) = &self.tpm {
            tpm.check()?;
        }
        self.check_tenants()
    }

    fn check_tenants(&self) -> Result<(), String> {
        // A tenant claims its machines in shirudo.tenant_machines and
        // registers its accounts in shirudo.tenant_aws_accounts, so
        // with tpm or aws_roles the file may name none; with aws alone
        // an instance is a tenant's only by an account the file gives
        // it.
        let tables = self.tpm.is_some() || self.aws_roles.is_some();
        if self.tenants.len() > TENANTS_MAX || (self.tenants.is_empty() && !tables) {
            return Err(format!("tenants does not name 1 to {TENANTS_MAX} tenants"));
        }
        // Whose each token and account is: no two tenants share one.
        let mut owner = BTreeMap::new();
        for (name, tenant) in &self.tenants {
            if !is_name(name) {
                return Err(format!(
                    "tenants: {name:?} is not a lowercase letter or digit and up to 62 of [a-z0-9._-]"
                ));
            }
            for token in &tenant.tokens {
                if !hex::is_hex_of(token, 32) {
                    return Err(format!(
                        "tenants.{name}.tokens: {token:?} is not 64 lowercase hex digits"
                    ));
                }
                claim(&mut owner, "tokens", token, name)?;
            }
            if tenant.aws_accounts.is_empty() && !tables {
                return Err(format!("tenants.{name} names no aws_accounts"));
            }
            for account in &tenant.aws_accounts {
                if !self
                    .aws
                    .as_ref()
                    .is_some_and(|aws| aws.accounts.contains(account))
                {
                    return Err(format!(
                        "tenants.{name}.aws_accounts: {account:?} is not in aws.accounts"
                    ));
                }
                claim(&mut owner, "aws_accounts", account, name)?;
            }
        }
        Ok(())
    }

    /// The tenant a token names, by its SHA-256.
    pub fn tenant_of(&self, token: &str) -> Option<(&str, &Tenant)> {
        let digest = token_sha256(token);
        self.tenants
            .iter()
            .find(|(_, tenant)| tenant.tokens.contains(&digest))
            .map(|(name, tenant)| (name.as_str(), tenant))
    }
}

/// Records that `item` is `name`'s, refusing one another tenant has or
/// one named twice.
fn claim<'a>(
    owner: &mut BTreeMap<&'a str, &'a str>,
    what: &str,
    item: &'a str,
    name: &'a str,
) -> Result<(), String> {
    match owner.insert(item, name) {
        Some(other) if other != name => {
            Err(format!("tenants.{name}.{what}: {item:?} is also {other}'s"))
        }
        Some(_) => Err(format!("tenants.{name}.{what} names {item:?} twice")),
        None => Ok(()),
    }
}

/// A tenant token as a node sends it: 22 to 256 characters of the
/// token68 alphabet of RFC 9110, which an Authorization header carries
/// as it is. 22 base64 characters hold 128 bits.
pub fn is_tenant_token(s: &str) -> bool {
    (22..=256).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=')
        })
}

/// A new tenant token: 32 bytes from the system's generator in
/// base64url without padding, 43 characters. None when the generator
/// gives no bytes. The token is wiped when it is dropped.
pub fn new_tenant_token() -> Option<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(bytes.as_mut_slice()).ok()?;
    Some(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice())))
}

/// The SHA-256 of a tenant token, in lowercase hex, as the policy and
/// shirudo.tenant_tokens hold it.
pub fn token_sha256(token: &str) -> String {
    hex::encode(&Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r#"{"challenge_ttl_s": 600,
 "expect": null,
 "aws": {"source": "aws:123456789012", "accounts": ["123456789012"],
         "regions": ["eu-central-1"], "image_ids": null,
         "require_tags": {"shirudo:group": "prod-eu"}, "node_id": "instance-id"},
 "tpm": {"ek_ca": "/etc/enroll/ek-ca.pem"},
 "tenants": {"acme": {"tokens": ["0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"],
                      "aws_accounts": ["123456789012"]}}}"#;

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
        assert_eq!(policy.tpm.unwrap().ek_ca, "/etc/enroll/ek-ca.pem");
    }

    #[test]
    fn one_provider_is_enough_and_none_is_refused() {
        let tpm_only = format!(
            r#"{{"tpm": {{"ek_ca": "/ca.pem"}}, "tenants": {{"t": {{"tokens": ["{}"]}}}}}}"#,
            "0b".repeat(32)
        );
        let policy = Policy::parse(tpm_only.as_bytes()).unwrap();
        assert!(policy.aws.is_none());
        assert_eq!(policy.challenge_ttl_s, 600);
        assert!(refused(r#"{"tenants": {}}"#).contains("neither"));
        assert!(refused(r#"{"aws": null, "tpm": null, "tenants": {}}"#).contains("neither"));
    }

    #[test]
    fn roles_alone_are_a_provider() {
        // Its tenants register their accounts, so the file names none.
        let policy = Policy::parse(br#"{"aws_roles": {}, "tenants": {}}"#).unwrap();
        let roles = policy.aws_roles.unwrap();
        assert_eq!(roles.partition, "aws");
        assert_eq!(roles.session_name, "shirudo-enroll");
        let policy = Policy::parse(
            br#"{"aws_roles": {"partition": "aws-us-gov", "session_name": "enroll@example"},
                 "tenants": {"t": {}}}"#,
        )
        .unwrap();
        assert_eq!(policy.aws_roles.unwrap().partition, "aws-us-gov");
        for (roles, why) in [
            (r#"{"partition": "azure"}"#, "aws_roles.partition"),
            (r#"{"partition": ""}"#, "aws_roles.partition"),
            (r#"{"session_name": "x"}"#, "aws_roles.session_name"),
            (r#"{"session_name": "a b"}"#, "aws_roles.session_name"),
            (r#"{"session_name": "a/b"}"#, "aws_roles.session_name"),
            (r#"{"role": "x"}"#, "unknown field"),
        ] {
            let doc = format!(r#"{{"aws_roles": {roles}, "tenants": {{}}}}"#);
            assert!(refused(&doc).contains(why), "{roles}");
        }
        let long = format!(
            r#"{{"aws_roles": {{"session_name": "{}"}}, "tenants": {{}}}}"#,
            "a".repeat(65)
        );
        assert!(refused(&long).contains("aws_roles.session_name"));
    }

    #[test]
    fn tenants_are_checked() {
        let token = "0b".repeat(32);
        let no_tpm = DOC.replace(r#""tpm": {"ek_ca": "/etc/enroll/ek-ca.pem"},"#, "");
        // None, a bad name, a token not a digest, tokens not a list.
        assert!(
            refused(&with(r#""tenants": {"acme": "#, r#""tenants": {}, "x": {"#)).contains("x")
        );
        refused(&DOC.replace(r#""tenants": {"acme": "#, r#""tenants": {"Acme": "#));
        refused(&DOC.replace(&token, "0B0B"));
        refused(&DOC.replace(&format!(r#"["{token}"]"#), "null"));
        refused(&DOC.replace(&format!(r#"["{token}"]"#), &format!(r#""{token}""#)));
        // Without tpm, where a tenant claims its machines, no tenant
        // and a tenant without an account enroll nothing.
        Policy::parse(no_tpm.as_bytes()).unwrap();
        assert!(
            refused(&no_tpm.replace(r#"["123456789012"]}}}"#, "[]}}}")).contains("no aws_accounts")
        );
        let none = |doc: &str| {
            let at = doc.find(r#""tenants""#).unwrap();
            format!(r#"{}"tenants": {{}}}}"#, &doc[..at])
        };
        assert!(refused(&none(&no_tpm)).contains("tenants does not name"));
        let claimed = Policy::parse(none(DOC).as_bytes()).unwrap();
        assert!(claimed.tenants.is_empty());
        Policy::parse(with(r#"["123456789012"]}}}"#, "[]}}}").as_bytes()).unwrap();
        // An account the provider does not know, a key list as the
        // inventory had it.
        assert!(
            refused(&with(
                r#""aws_accounts": ["123456789012""#,
                r#""aws_accounts": ["210987654321""#
            ))
            .contains("not in aws.accounts")
        );
        refused(&with(
            r#""aws_accounts": "#,
            r#""eks": [], "aws_accounts": "#,
        ));
        refused(&with(r#""ek_ca": "#, r#""inventory": {}, "ek_ca": "#));
        refused(&with(r#""ek_ca": "#, r#""claims": true, "ek_ca": "#));
        // A tenant named twice.
        let again = format!(
            r#""tenants": {{"acme": {{"tokens": ["{}"]}}, "acme": "#,
            "0c".repeat(32)
        );
        assert!(refused(&with(r#""tenants": {"acme": "#, &again)).contains("twice"));
        // A token or an account of two tenants.
        let other = |body: &str| {
            with(
                r#""tenants": {"#,
                &format!(r#""tenants": {{"other": {body}, "#),
            )
        };
        for body in [
            format!(r#"{{"tokens": ["{token}"]}}"#),
            format!(
                r#"{{"tokens": ["{}"], "aws_accounts": ["123456789012"]}}"#,
                "0c".repeat(32)
            ),
        ] {
            assert!(refused(&other(&body)).contains("also"), "{body}");
        }
        // A token given twice within a tenant.
        assert!(
            refused(&DOC.replace(
                &format!(r#"["{token}"]"#),
                &format!(r#"["{token}", "{token}"]"#)
            ))
            .contains("twice")
        );
    }

    #[test]
    fn a_tenant_may_name_no_token() {
        let token = "0b".repeat(32);
        for doc in [
            DOC.replace(&format!(r#"["{token}"]"#), "[]"),
            DOC.replace(&format!(r#""tokens": ["{token}"],"#), ""),
        ] {
            let policy = Policy::parse(doc.as_bytes()).unwrap();
            let acme = &policy.tenants["acme"];
            assert!(acme.tokens.is_empty());
            // It still says which machines are the tenant's.
            assert_eq!(acme.aws_accounts, ["123456789012"]);
            assert!(
                policy
                    .tenant_of("s3cret-token-of-acme-0123456789")
                    .is_none()
            );
        }
    }

    #[test]
    fn a_token_names_its_tenant_by_digest() {
        let token = "s3cret-token-of-acme-0123456789";
        let doc = DOC.replace(&"0b".repeat(32), &token_sha256(token));
        let policy = Policy::parse(doc.as_bytes()).unwrap();
        let (name, tenant) = policy.tenant_of(token).unwrap();
        assert_eq!(name, "acme");
        assert_eq!(tenant.aws_accounts, ["123456789012"]);
        assert!(policy.tenant_of("s3cret-token-of-acme-012345678").is_none());
        assert!(policy.tenant_of(&token_sha256(token)).is_none());
        assert_eq!(
            token_sha256("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_new_token_is_one_a_node_may_send() {
        let token = new_tenant_token().unwrap();
        assert_eq!(token.len(), 43);
        assert!(is_tenant_token(&token));
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        );
        // 32 bytes, and not the same ones twice.
        assert_eq!(URL_SAFE_NO_PAD.decode(token.as_bytes()).unwrap().len(), 32);
        assert_ne!(*token, *new_tenant_token().unwrap());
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
        refused(&with(r#""source": "aws:123456789012", "#, ""));
        // A source longer than a session token has room for.
        let long = format!("\"{}\"", "s".repeat(SOURCE_MAX + 1));
        refused(&with(r#""aws:123456789012""#, &long));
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

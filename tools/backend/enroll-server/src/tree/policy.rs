// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The tree service's policy file: its limits, how long it reuses an
//! answer, and whose tokens it takes. It is strict JSON. A key the
//! service does not know refuses the file, so a misspelled restriction
//! is never read as no restriction.

use serde::Deserialize;

use super::keyset::KeySource;
use super::names::is_text;
use super::proto::LIST_MAX;
use crate::strict;

/// A policy file is a few hundred bytes.
pub const POLICY_MAX: usize = 64 * 1024;

/// The longest issuer or audience.
const CLAIM_MAX: usize = 255;

/// The most tenants a policy lets the service make.
const TENANTS_MAX: u32 = 1_000_000;

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default, deserialize_with = "strict::object")]
    pub limits: Limits,
    /// How long the answer to a node's query is reused.
    #[serde(default = "default_ttl")]
    pub assignment_ttl_s: u64,
    #[serde(deserialize_with = "strict::object")]
    pub tokens: Tokens,
    /// Whether an account gets a tenant at its first login.
    #[serde(default, deserialize_with = "strict::object")]
    pub provision: Provision,
    /// The ARN of the AWS principal the enrollment service calls EC2
    /// as, shown to a tenant that registers an AWS account so that the
    /// role it makes there can trust it. The tree service calls AWS
    /// nowhere.
    #[serde(default, deserialize_with = "strict::present")]
    pub aws_principal: Option<String>,
}

/// Tenants the service makes itself, one for each account that logs
/// in and has none.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Provision {
    #[serde(default)]
    pub enabled: bool,
    /// The tenants the service makes at most.
    #[serde(default = "default_tenants")]
    pub max_tenants: u32,
}

fn default_tenants() -> u32 {
    1000
}

impl Default for Provision {
    fn default() -> Self {
        Provision {
            enabled: false,
            max_tenants: default_tenants(),
        }
    }
}

fn default_ttl() -> u64 {
    30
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
    /// The entries one answer to a list holds, at most LIST_MAX.
    #[serde(default = "default_list")]
    pub list_entries: usize,
    /// The machines one tenant claims at most.
    #[serde(default = "default_machines")]
    pub tenant_machines: u32,
    /// The AWS accounts one tenant registers at most. Each is a role
    /// the enrollment service may have to assume for one enrollment.
    #[serde(default = "default_aws_accounts")]
    pub tenant_aws_accounts: u32,
}

fn default_aws_accounts() -> u32 {
    8
}

fn default_machines() -> u32 {
    1024
}

fn default_list() -> usize {
    LIST_MAX
}

/// A node asks once a minute, and the nodes of a site may share one
/// address: the default lets 1000 of them.
fn default_budget() -> u32 {
    1000
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            per_ip_burst: default_budget(),
            per_ip_per_minute: default_budget(),
            list_entries: default_list(),
            tenant_machines: default_machines(),
            tenant_aws_accounts: default_aws_accounts(),
        }
    }
}

/// Whose tokens an operator may call with.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Tokens {
    /// The `iss` a token must carry.
    pub issuer: String,
    /// What a token's `aud` must hold.
    pub audience: String,
    /// The issuer's public keys, a JWK set, read once at start. A
    /// policy names this or `keys_url`.
    #[serde(default, deserialize_with = "strict::present")]
    pub keys_file: Option<String>,
    /// Where the issuer publishes its public keys, an `https` URL the
    /// service fetches the JWK set from, for an issuer that changes
    /// its keys on its own.
    #[serde(default, deserialize_with = "strict::present")]
    pub keys_url: Option<String>,
    /// PEM roots to check the server of `keys_url` against, in place
    /// of the system's.
    #[serde(default, deserialize_with = "strict::present")]
    pub keys_ca_file: Option<String>,
    /// How often the service fetches `keys_url` again.
    #[serde(default = "default_refresh")]
    pub keys_refresh_s: u64,
    /// The longest a token may live, from `iat` to `exp`.
    #[serde(default = "default_lifetime")]
    pub max_lifetime_s: u64,
    /// How far the issuer's clock and the service's may differ.
    #[serde(default = "default_leeway")]
    pub leeway_s: u64,
    /// The claim that holds the operator's name. An identity provider
    /// that puts an identifier of its own in `sub` has the name in
    /// another, `email` for one.
    #[serde(default = "default_operator_claim")]
    pub operator_claim: String,
    /// Where a caller's tenant comes from.
    #[serde(default)]
    pub tenant_from: TenantFrom,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TenantFrom {
    /// The token's `tenant` claim: the issuer decides.
    #[default]
    Claim,
    /// The rows of shirudo.tenant_members for the token's `sub`, for
    /// an identity provider whose tokens name an account and nothing
    /// else.
    Members,
}

fn default_refresh() -> u64 {
    300
}

fn default_operator_claim() -> String {
    "sub".into()
}

fn default_lifetime() -> u64 {
    3600
}

fn default_leeway() -> u64 {
    60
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
        if !(1..=LIST_MAX).contains(&limits.list_entries) {
            return Err(format!("limits.list_entries is not from 1 to {LIST_MAX}"));
        }
        if !(1..=1_000_000).contains(&limits.tenant_machines) {
            return Err("limits.tenant_machines is not from 1 to 1000000".into());
        }
        if !(1..=64).contains(&limits.tenant_aws_accounts) {
            return Err("limits.tenant_aws_accounts is not from 1 to 64".into());
        }
        if let Some(principal) = &self.aws_principal
            && !(principal.starts_with("arn:") && is_text(principal, 256))
        {
            return Err("aws_principal is not an ARN of at most 256 bytes".into());
        }
        if !(1..=3600).contains(&self.assignment_ttl_s) {
            return Err("assignment_ttl_s is not from 1 to 3600".into());
        }
        if !(1..=TENANTS_MAX).contains(&self.provision.max_tenants) {
            return Err(format!(
                "provision.max_tenants is not from 1 to {TENANTS_MAX}"
            ));
        }
        self.tokens.check()
    }
}

impl Tokens {
    /// Checks the values of a policy file's `tokens`.
    pub fn check(&self) -> Result<(), String> {
        for (name, value) in [
            ("issuer", &self.issuer),
            ("audience", &self.audience),
            ("operator_claim", &self.operator_claim),
        ] {
            if !is_text(value, CLAIM_MAX) {
                return Err(format!(
                    "tokens.{name} is not 1 to {CLAIM_MAX} bytes with no control character"
                ));
            }
        }
        let absolute = |path: &String| path.starts_with('/') && !path.contains('\0');
        match (&self.keys_file, &self.keys_url) {
            (Some(file), None) if absolute(file) => {}
            (Some(_), None) => return Err("tokens.keys_file is not an absolute path".into()),
            (None, Some(url)) => KeySource::parse(url).map(|_| ())?,
            _ => return Err("tokens names one of keys_file and keys_url".into()),
        }
        match &self.keys_ca_file {
            Some(_) if self.keys_url.is_none() => {
                return Err("tokens.keys_ca_file goes with keys_url".into());
            }
            Some(file) if !absolute(file) => {
                return Err("tokens.keys_ca_file is not an absolute path".into());
            }
            _ => {}
        }
        if !(60..=86400).contains(&self.keys_refresh_s) {
            return Err("tokens.keys_refresh_s is not from 60 to 86400".into());
        }
        if !(1..=86400).contains(&self.max_lifetime_s) {
            return Err("tokens.max_lifetime_s is not from 1 to 86400".into());
        }
        if self.leeway_s > 300 {
            return Err("tokens.leeway_s is not from 0 to 300".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r#"{"limits": {"per_ip_burst": 1000, "per_ip_per_minute": 1000},
 "assignment_ttl_s": 30,
 "tokens": {"issuer": "https://issuer.example", "audience": "shirudo-tree",
            "keys_file": "/etc/tree/keys.json", "max_lifetime_s": 3600, "leeway_s": 60}}"#;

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
        assert_eq!(policy.assignment_ttl_s, 30);
        assert_eq!(policy.tokens.issuer, "https://issuer.example");
        assert_eq!(policy.tokens.audience, "shirudo-tree");
        assert_eq!(
            policy.tokens.keys_file.as_deref(),
            Some("/etc/tree/keys.json")
        );
        assert_eq!(
            (policy.tokens.max_lifetime_s, policy.tokens.leeway_s),
            (3600, 60)
        );
    }

    #[test]
    fn what_is_left_out_takes_its_default() {
        let least = r#"{"tokens": {"issuer": "i", "audience": "a", "keys_file": "/k"}}"#;
        let policy = Policy::parse(least.as_bytes()).unwrap();
        assert_eq!(
            policy,
            Policy::parse(
                DOC.replace("https://issuer.example", "i")
                    .replace("shirudo-tree", "a")
                    .replace("/etc/tree/keys.json", "/k")
                    .as_bytes()
            )
            .unwrap()
        );
        assert_eq!(policy.tokens.operator_claim, "sub");
        let by_email = least.replace(
            r#""keys_file""#,
            r#""operator_claim": "email", "keys_file""#,
        );
        let policy = Policy::parse(by_email.as_bytes()).unwrap();
        assert_eq!(policy.tokens.operator_claim, "email");
        assert!(refused(&by_email.replace("email", "")).contains("operator_claim"));
        let by_url = least.replace(
            r#""keys_file": "/k""#,
            r#""keys_url": "https://dex.example/keys""#,
        );
        let policy = Policy::parse(by_url.as_bytes()).unwrap();
        assert_eq!(
            policy.tokens.keys_url.as_deref(),
            Some("https://dex.example/keys")
        );
        assert_eq!(
            (policy.tokens.keys_file, policy.tokens.keys_refresh_s),
            (None, 300)
        );
        let with = |more: &str| by_url.replace(r#""keys_url""#, &format!(r#"{more}, "keys_url""#));
        assert!(
            Policy::parse(with(r#""keys_ca_file": "/ca.pem", "keys_refresh_s": 60"#).as_bytes())
                .is_ok()
        );
        assert!(refused(&with(r#""keys_file": "/k""#)).contains("one of keys_file and keys_url"));
        assert!(refused(&with(r#""keys_ca_file": "ca.pem""#)).contains("keys_ca_file"));
        assert!(refused(&with(r#""keys_refresh_s": 59"#)).contains("keys_refresh_s"));
        assert!(refused(&by_url.replace("https:", "http:")).contains("https"));
        assert!(
            refused(&least.replace(
                r#""keys_file""#,
                r#""keys_ca_file": "/ca.pem", "keys_file""#
            ))
            .contains("goes with keys_url")
        );
        assert_eq!(policy.tokens.tenant_from, TenantFrom::Claim);
        let from = |how: &str| {
            least.replace(
                r#""keys_file""#,
                &format!(r#""tenant_from": {how}, "keys_file""#),
            )
        };
        let members = Policy::parse(from(r#""members""#).as_bytes()).unwrap();
        assert_eq!(members.tokens.tenant_from, TenantFrom::Members);
        assert!(Policy::parse(from(r#""claim""#).as_bytes()).is_ok());
        assert!(refused(&from(r#""groups""#)).contains("groups"));
        assert!(Policy::parse(from("true").as_bytes()).is_err());
        assert_eq!(
            policy.provision,
            Provision {
                enabled: false,
                max_tenants: 1000
            }
        );
        let provision = |text: &str| least.replacen('{', &format!(r#"{{"provision": {text}, "#), 1);
        let policy =
            Policy::parse(provision(r#"{"enabled": true, "max_tenants": 5}"#).as_bytes()).unwrap();
        assert_eq!(
            policy.provision,
            Provision {
                enabled: true,
                max_tenants: 5
            }
        );
        assert!(Policy::parse(provision(r#"{"enabled": true}"#).as_bytes()).is_ok());
        assert!(refused(&provision(r#"{"max_tenants": 0}"#)).contains("max_tenants"));
        assert!(refused(&provision(r#"{"max_tenants": 1000001}"#)).contains("max_tenants"));
        assert!(refused(&provision(r#"{"enable": true}"#)).contains("enable"));
        assert!(refused(&provision("true")).contains("an object"));
        assert!(refused("{}").contains("tokens"));
        assert!(refused(r#"{"tokens": null}"#).contains("null"));
        assert!(refused(r#"{"tokens": {"issuer": "i", "audience": "a"}}"#).contains("keys_file"));
    }

    #[test]
    fn an_unknown_key_refuses_the_file() {
        assert!(refused(&with(r#""assignment_ttl_s": 30"#, r#""ttl": 30"#)).contains("ttl"));
        assert!(refused(&with(r#""per_ip_burst": 1000"#, r#""per_ip": 1000"#)).contains("per_ip"));
        assert!(refused(&with(r#""leeway_s": 60"#, r#""leeway": 60"#)).contains("leeway"));
        assert!(
            refused(&with(
                r#""leeway_s": 60"#,
                r#""leeway_s": 60, "jwks_uri": "https://x""#
            ))
            .contains("jwks_uri")
        );
    }

    #[test]
    fn a_key_given_twice_refuses_the_file() {
        for (from, to) in [
            (
                r#""assignment_ttl_s": 30"#,
                r#""assignment_ttl_s": 30, "assignment_ttl_s": 60"#,
            ),
            (
                r#""per_ip_burst": 1000"#,
                r#""per_ip_burst": 1000, "per_ip_burst": 1"#,
            ),
            (
                r#""audience": "shirudo-tree""#,
                r#""audience": "shirudo-tree", "audience": "other""#,
            ),
        ] {
            assert!(refused(&with(from, to)).contains("duplicate"), "{to}");
        }
    }

    #[test]
    fn values_are_checked() {
        for (from, to) in [
            (r#""per_ip_burst": 1000"#, r#""per_ip_burst": 0"#),
            (r#""per_ip_per_minute": 1000"#, r#""per_ip_per_minute": 0"#),
            (r#""per_ip_burst": 1000"#, r#""per_ip_burst": -1"#),
            (r#""per_ip_burst": 1000"#, r#""per_ip_burst": "1000""#),
            (r#""per_ip_burst": 1000"#, r#""list_entries": 0"#),
            (r#""per_ip_burst": 1000"#, r#""list_entries": 257"#),
            (r#""per_ip_burst": 1000"#, r#""tenant_machines": 0"#),
            (r#""per_ip_burst": 1000"#, r#""tenant_machines": 1000001"#),
            (r#""per_ip_burst": 1000"#, r#""tenant_aws_accounts": 0"#),
            (r#""per_ip_burst": 1000"#, r#""tenant_aws_accounts": 65"#),
            (
                r#""assignment_ttl_s": 30"#,
                r#""assignment_ttl_s": 30, "aws_principal": "role/shirudo""#,
            ),
            (
                r#""assignment_ttl_s": 30"#,
                r#""assignment_ttl_s": 30, "aws_principal": null"#,
            ),
            (r#""assignment_ttl_s": 30"#, r#""assignment_ttl_s": 0"#),
            (r#""assignment_ttl_s": 30"#, r#""assignment_ttl_s": 3601"#),
            (r#""https://issuer.example""#, r#""""#),
            (r#""https://issuer.example""#, r#""a\u0007""#),
            (r#""https://issuer.example""#, r#"null"#),
            (r#""shirudo-tree""#, r#""""#),
            (r#""shirudo-tree""#, r#"["shirudo-tree"]"#),
            (r#""/etc/tree/keys.json""#, r#""keys.json""#),
            (r#""/etc/tree/keys.json""#, r#""""#),
            (
                r#""/etc/tree/keys.json""#,
                r#""https://issuer.example/jwks""#,
            ),
            (r#""max_lifetime_s": 3600"#, r#""max_lifetime_s": 0"#),
            (r#""max_lifetime_s": 3600"#, r#""max_lifetime_s": 86401"#),
            (r#""leeway_s": 60"#, r#""leeway_s": 301"#),
            (r#""leeway_s": 60"#, r#""leeway_s": 1.5"#),
        ] {
            refused(&with(from, to));
        }
        let long = format!("\"{}\"", "i".repeat(CLAIM_MAX + 1));
        refused(&with(r#""https://issuer.example""#, &long));
        // The bounds themselves pass.
        for (from, to) in [
            (r#""assignment_ttl_s": 30"#, r#""assignment_ttl_s": 3600"#),
            (r#""max_lifetime_s": 3600"#, r#""max_lifetime_s": 86400"#),
            (r#""leeway_s": 60"#, r#""leeway_s": 0"#),
            (r#""per_ip_burst": 1000"#, r#""tenant_aws_accounts": 64"#),
            (
                r#""assignment_ttl_s": 30"#,
                r#""assignment_ttl_s": 30, "aws_principal": "arn:aws:iam::999900001111:role/shirudo""#,
            ),
        ] {
            assert!(Policy::parse(with(from, to).as_bytes()).is_ok(), "{to}");
        }
        // The members of an object in their order, without their names.
        refused(&with(
            r#"{"per_ip_burst": 1000, "per_ip_per_minute": 1000}"#,
            "[1000, 1000]",
        ));
        refused(
            r#"[{"per_ip_burst": 1}, 30, {"issuer": "i", "audience": "a", "keys_file": "/k"}]"#,
        );
        refused(r#"{"tokens": ["i", "a", "/k"]}"#);
        // Not JSON, trailing bytes, over the cap.
        refused("{");
        refused(&format!("{DOC} x"));
        refused(&format!("{DOC}{}", " ".repeat(POLICY_MAX)));
    }
}

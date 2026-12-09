// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The `tokens` of a service's policy file: whose tokens an operator
//! may call with, where the issuer's keys are, and where a caller's
//! tenant comes from.

use serde::Deserialize;

use super::keyset::KeySource;
use crate::runtime::names::is_text;
use crate::runtime::strict;

/// The longest issuer or audience.
pub const CLAIM_MAX: usize = 255;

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

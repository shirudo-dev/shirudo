// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The records a tenant keeps: the machines it claims, the AWS
//! accounts it registers, the tokens its nodes send and the accounts
//! that act in it. The tree service writes them for the tenant's
//! operators, and the enrollment service reads the machines, the
//! accounts and the tokens.

use std::collections::BTreeMap;

use serde::Serialize;

use super::names::{is_account, is_image_id, is_region, is_tag};

/// The role of the account a tenant was made for.
pub const ROLE_OWNER: &str = "owner";

/// A tenant an account acts in, and as what.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Membership {
    pub tenant: String,
    pub role: String,
}

/// The tokens made for its operators that a tenant has at once. A
/// tenant replaces a token with two for a while; 16 leaves room for a
/// token per site or image and bounds what one stolen operator token
/// can add.
pub const OPERATOR_TOKENS_MAX: usize = 16;

/// A machine the tenant claims, by the name of its TPM's endorsement
/// key, and the node ID its enrollment records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Machine {
    pub ek_name: String,
    pub node_id: String,
}

/// An AWS account a tenant registers, with the role the enrollment
/// service assumes in it and what an instance of it must be to enroll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AwsAccount {
    pub account: String,
    /// The name of the role, never its ARN: the service builds that
    /// from the account, so a role of another account cannot be named.
    pub role: String,
    /// Tried in order until one knows the instance.
    pub regions: Vec<String>,
    /// Empty accepts any AMI.
    pub image_ids: Vec<String>,
    pub require_tags: BTreeMap<String, String>,
}

/// The external ID the service gives when it assumes a role a tenant
/// made for it. A tenant's name is the backend's to give and comes from
/// the token of the node that enrolls, never from a request, so one
/// tenant cannot have the service act under another's.
pub fn external_id(tenant: &str) -> String {
    format!("shirudo:{tenant}")
}

/// The regions an account names at most.
pub const AWS_REGIONS_MAX: usize = 16;
/// The AMIs an account names at most.
pub const AWS_IMAGES_MAX: usize = 32;
/// The tags an account requires at most.
pub const AWS_TAGS_MAX: usize = 8;

/// An IAM role name: 1 to 64 of the characters IAM takes, without a
/// path.
pub fn is_role_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
}

fn has_duplicate(list: &[String]) -> bool {
    list.iter()
        .enumerate()
        .any(|(n, item)| list[..n].contains(item))
}

impl AwsAccount {
    /// Why the record is not one the service stores, for a body and
    /// for a row alike.
    pub fn check(&self) -> Result<(), String> {
        if !is_account(&self.account) {
            return Err("the account is not 12 digits".into());
        }
        if !is_role_name(&self.role) {
            return Err("role is not the name of an IAM role".into());
        }
        if !(1..=AWS_REGIONS_MAX).contains(&self.regions.len())
            || has_duplicate(&self.regions)
            || !self.regions.iter().all(|region| is_region(region))
        {
            return Err(format!(
                "regions is not 1 to {AWS_REGIONS_MAX} region names, each once"
            ));
        }
        if self.image_ids.len() > AWS_IMAGES_MAX
            || has_duplicate(&self.image_ids)
            || !self.image_ids.iter().all(|image| is_image_id(image))
        {
            return Err(format!(
                "image_ids is not at most {AWS_IMAGES_MAX} AMI IDs, each once"
            ));
        }
        if self.require_tags.len() > AWS_TAGS_MAX
            || !self.require_tags.iter().all(|(k, v)| is_tag(k, v))
        {
            return Err(format!(
                "require_tags is not at most {AWS_TAGS_MAX} tags EC2 can hold"
            ));
        }
        Ok(())
    }
}

/// Who put a tenant token's row into shirudo.tenant_tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// jobs/tenants-put, from the enrollment service's policy.
    Policy,
    /// The tree service, for an operator.
    Operator,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Policy => "policy",
            Source::Operator => "operator",
        }
    }

    pub fn parse(s: &str) -> Option<Source> {
        match s {
            "policy" => Some(Source::Policy),
            "operator" => Some(Source::Operator),
            _ => None,
        }
    }
}

/// A tenant token as the service knows it: by its SHA-256, in
/// lowercase hex. The token itself is in no record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantToken {
    pub token_sha256: String,
    pub source: Source,
    /// The operator the token was made for. Empty for a policy's.
    pub put_by: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_is_written_as_the_table_has_it() {
        for source in [Source::Policy, Source::Operator] {
            assert_eq!(Source::parse(source.as_str()), Some(source));
        }
        assert_eq!(Source::parse("Operator"), None);
        assert_eq!(Source::parse(""), None);
        // What the enrollment service asks the table for.
        assert_eq!(
            Source::Operator.as_str(),
            crate::enroll::store::OPERATOR_SOURCE
        );
    }
}

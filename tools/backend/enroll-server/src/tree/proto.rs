// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The messages of the tree service: the query a node sends and the
//! assignment it gets, and the records operators put and read. Every
//! parser refuses what it does not know: an unknown key, a key given
//! twice, a value in another form.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{names, strict};
use crate::policy::{
    is_account, is_image_id, is_node_id, is_region, is_tag, is_tenant_token, token_sha256,
    unique_map,
};
use crate::{hex, tpm};

pub const QUERY_SCHEMA: &str = "shirudo.tree.query/1";
pub const ASSIGNMENT_SCHEMA: &str = "shirudo.tree.assignment/1";
pub const TREE_SCHEMA: &str = "shirudo.tree.record/1";
pub const TREES_SCHEMA: &str = "shirudo.tree.records/1";
pub const GROUP_SCHEMA: &str = "shirudo.tree.group/1";
pub const GROUPS_SCHEMA: &str = "shirudo.tree.groups/1";
pub const NODE_SCHEMA: &str = "shirudo.tree.node/1";
pub const NODES_SCHEMA: &str = "shirudo.tree.nodes/1";
pub const BUILD_SCHEMA: &str = "shirudo.tree.build/1";
pub const BUILDS_SCHEMA: &str = "shirudo.tree.builds/1";
pub const MACHINE_SCHEMA: &str = "shirudo.tree.machine/1";
pub const MACHINES_SCHEMA: &str = "shirudo.tree.machines/1";
pub const AWS_ACCOUNT_SCHEMA: &str = "shirudo.tree.aws-account/1";
pub const AWS_ACCOUNTS_SCHEMA: &str = "shirudo.tree.aws-accounts/1";
pub const TENANT_TOKEN_SCHEMA: &str = "shirudo.tree.tenant-token/1";
pub const TENANT_TOKENS_SCHEMA: &str = "shirudo.tree.tenant-tokens/1";
pub const LOGIN_SCHEMA: &str = "shirudo.tree.login/1";

/// The tenants one reply to a login names.
pub const MEMBERSHIPS_MAX: usize = 64;

/// The role of the account a tenant was made for.
pub const ROLE_OWNER: &str = "owner";

/// A tenant an account acts in, and as what.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Membership {
    pub tenant: String,
    pub role: String,
}

/// The reply to a login: who the token names and the tenants that
/// account acts in.
#[derive(Serialize)]
pub struct LoginDoc<'a> {
    pub schema: &'static str,
    pub operator: &'a str,
    pub tenants: &'a [Membership],
}

/// A query holds a schema, a name of 68 characters and a token of at
/// most 256.
pub const QUERY_MAX: usize = 1024;
/// The most an assignment takes, and what a target reads of a reply.
pub const ASSIGNMENT_MAX: usize = 4096;
/// The body of an operator's put. A tree record is the largest, under
/// 1 KiB without white space.
pub const RECORD_MAX: usize = 4096;
/// The entries of one list reply. The rest follows `next`.
pub const LIST_MAX: usize = 256;
/// The tokens made for its operators that a tenant has at once. A
/// tenant replaces a token with two for a while; 16 leaves room for a
/// token per site or image and bounds what one stolen operator token
/// can add.
pub const OPERATOR_TOKENS_MAX: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawQuery {
    schema: String,
    ak_name: String,
    tenant_token: Zeroizing<String>,
}

/// A node's query: the name of its attestation key and the SHA-256 of
/// its tenant's token, in lowercase hex. The token itself is not kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    pub ak_name: String,
    pub token_sha256: String,
}

/// Parses a node's query. The error says what is wrong, for the
/// service's log, never for the reply.
pub fn parse_query(body: &[u8]) -> Result<Query, String> {
    if body.len() > QUERY_MAX {
        return Err("larger than a query".into());
    }
    let raw: RawQuery = strict::from_slice(body).map_err(|e| e.to_string())?;
    if raw.schema != QUERY_SCHEMA {
        return Err("not a shirudo.tree.query/1".into());
    }
    if !tpm::is_name(&raw.ak_name) {
        return Err("ak_name is not 000b and 64 lowercase hex digits".into());
    }
    if !is_tenant_token(&raw.tenant_token) {
        return Err("tenant_token is not 22 to 256 characters of a bearer token".into());
    }
    Ok(Query {
        token_sha256: token_sha256(&raw.tenant_token),
        ak_name: raw.ak_name,
    })
}

/// Where a tree is published. The values are checked ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tree {
    pub tree_id: String,
    pub endpoint: String,
    pub reference: String,
}

/// A deployment group and the tree its nodes follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub tree_id: String,
}

/// A build of shirudo the tenant's nodes may run, by the version_id a
/// node reports, and what the operator noted about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Build {
    pub version_id: String,
    pub note: String,
}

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

/// The longest note of a build, in bytes.
pub const BUILD_NOTE_MAX: usize = 256;

/// A note may be empty, and holds no control character.
pub fn is_build_note(s: &str) -> bool {
    s.is_empty() || names::is_text(s, BUILD_NOTE_MAX)
}

/// A version_id: a SHA-256 in lowercase hex.
pub fn is_version_id(s: &str) -> bool {
    hex::is_hex_of(s, 32)
}

/// A node, by its attestation key's name, and its deployment group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub ak_name: String,
    pub group: String,
}

/// How a key enrolled, as shirudo.enrollments has it: the name the
/// node was given and what vouched for the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrollment {
    pub node_id: String,
    pub source: String,
}

/// The longest node_id or source a reply carries, in bytes.
pub const ENROLLMENT_LABEL_MAX: usize = 256;

/// What a tenant has of a key: the group it is in, if any, and its
/// enrollment into the tenant, if it enrolled there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeState {
    pub ak_name: String,
    pub group: Option<String>,
    pub enrollment: Option<Enrollment>,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTree {
    schema: String,
    #[serde(default, deserialize_with = "strict::present")]
    tree_id: Option<String>,
    endpoint: String,
    reference: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGroup {
    schema: String,
    #[serde(default, deserialize_with = "strict::present")]
    group: Option<String>,
    tree_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuild {
    schema: String,
    #[serde(default, deserialize_with = "strict::present")]
    version_id: Option<String>,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNode {
    schema: String,
    #[serde(default, deserialize_with = "strict::present")]
    ak_name: Option<String>,
    group: String,
}

/// The name a record is put under is its path's. A body may repeat it,
/// as a reply does, but not name another.
fn same_name(what: &str, path: &str, body: Option<String>) -> Result<(), String> {
    match body {
        Some(name) if name != path => Err(format!("{what} is not the name in the path")),
        _ => Ok(()),
    }
}

fn body_of<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, String> {
    if body.len() > RECORD_MAX {
        return Err("larger than a record".into());
    }
    strict::from_slice(body).map_err(|e| e.to_string())
}

/// Parses the body of `PUT /v1/trees/<tree_id>`.
pub fn parse_tree(tree_id: &str, body: &[u8]) -> Result<Tree, String> {
    let raw: RawTree = body_of(body)?;
    if raw.schema != TREE_SCHEMA {
        return Err("not a shirudo.tree.record/1".into());
    }
    if !names::is_tree_id(tree_id) {
        return Err("the tree_id is not a package name of at most 127 bytes".into());
    }
    same_name("tree_id", tree_id, raw.tree_id)?;
    if !names::is_endpoint(&raw.endpoint) {
        return Err("endpoint is not oci://<host>[:<port>]/<repository> under 512 bytes".into());
    }
    if !names::is_reference(&raw.reference) {
        return Err("reference is not a tag or digest of at most 127 bytes".into());
    }
    Ok(Tree {
        tree_id: tree_id.to_string(),
        endpoint: raw.endpoint,
        reference: raw.reference,
    })
}

/// Parses the body of `PUT /v1/groups/<group>`.
pub fn parse_group(name: &str, body: &[u8]) -> Result<Group, String> {
    let raw: RawGroup = body_of(body)?;
    if raw.schema != GROUP_SCHEMA {
        return Err("not a shirudo.tree.group/1".into());
    }
    if !names::is_name(name) {
        return Err("the group is not a name of at most 63 bytes".into());
    }
    same_name("group", name, raw.group)?;
    if !names::is_tree_id(&raw.tree_id) {
        return Err("tree_id is not a package name of at most 127 bytes".into());
    }
    Ok(Group {
        name: name.to_string(),
        tree_id: raw.tree_id,
    })
}

/// Parses the body of `PUT /v1/builds/<version_id>`. A body without a
/// note puts an empty one.
pub fn parse_build(version_id: &str, body: &[u8]) -> Result<Build, String> {
    let raw: RawBuild = body_of(body)?;
    if raw.schema != BUILD_SCHEMA {
        return Err("not a shirudo.tree.build/1".into());
    }
    if !is_version_id(version_id) {
        return Err("the version_id is not 64 lowercase hex digits".into());
    }
    same_name("version_id", version_id, raw.version_id)?;
    if !is_build_note(&raw.note) {
        return Err("note is not text of at most 256 bytes".into());
    }
    Ok(Build {
        version_id: version_id.to_string(),
        note: raw.note,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMachine {
    schema: String,
    #[serde(default, deserialize_with = "strict::present")]
    ek_name: Option<String>,
    node_id: String,
}

/// Parses the body of `PUT /v1/machines/<ek_name>`.
pub fn parse_machine(ek_name: &str, body: &[u8]) -> Result<Machine, String> {
    let raw: RawMachine = body_of(body)?;
    if raw.schema != MACHINE_SCHEMA {
        return Err("not a shirudo.tree.machine/1".into());
    }
    if !tpm::is_ek_name(ek_name) {
        return Err("the ek_name is not the name of an endorsement key".into());
    }
    same_name("ek_name", ek_name, raw.ek_name)?;
    if !is_node_id(&raw.node_id) {
        return Err("node_id is not text of 1 to 255 bytes".into());
    }
    Ok(Machine {
        ek_name: ek_name.to_string(),
        node_id: raw.node_id,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAwsAccount {
    schema: String,
    #[serde(default, deserialize_with = "strict::present")]
    account: Option<String>,
    role: String,
    regions: Vec<String>,
    #[serde(default)]
    image_ids: Vec<String>,
    #[serde(default, deserialize_with = "unique_map")]
    require_tags: BTreeMap<String, String>,
}

/// Parses the body of `PUT /v1/aws-accounts/<account>`.
pub fn parse_aws_account(account: &str, body: &[u8]) -> Result<AwsAccount, String> {
    let raw: RawAwsAccount = body_of(body)?;
    if raw.schema != AWS_ACCOUNT_SCHEMA {
        return Err("not a shirudo.tree.aws-account/1".into());
    }
    same_name("account", account, raw.account)?;
    let record = AwsAccount {
        account: account.to_string(),
        role: raw.role,
        regions: raw.regions,
        image_ids: raw.image_ids,
        require_tags: raw.require_tags,
    };
    record.check()?;
    Ok(record)
}

/// Parses the body of `PUT /v1/nodes/<ak_name>`.
pub fn parse_node(ak_name: &str, body: &[u8]) -> Result<Node, String> {
    let raw: RawNode = body_of(body)?;
    if raw.schema != NODE_SCHEMA {
        return Err("not a shirudo.tree.node/1".into());
    }
    if !tpm::is_name(ak_name) {
        return Err("the ak_name is not 000b and 64 lowercase hex digits".into());
    }
    same_name("ak_name", ak_name, raw.ak_name)?;
    if !names::is_name(&raw.group) {
        return Err("group is not a name of at most 63 bytes".into());
    }
    Ok(Node {
        ak_name: ak_name.to_string(),
        group: raw.group,
    })
}

/// The reply to a query. The members are written in this order, the
/// one the format page gives.
#[derive(Serialize)]
pub struct Assignment<'a> {
    pub schema: &'static str,
    /// `assigned` or `unassigned`.
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<&'a str>,
}

impl<'a> Assignment<'a> {
    pub fn of(tree: Option<&'a Tree>) -> Assignment<'a> {
        Assignment {
            schema: ASSIGNMENT_SCHEMA,
            status: if tree.is_some() {
                "assigned"
            } else {
                "unassigned"
            },
            tree_id: tree.map(|t| t.tree_id.as_str()),
            endpoint: tree.map(|t| t.endpoint.as_str()),
            reference: tree.map(|t| t.reference.as_str()),
        }
    }
}

/// A tree as a reply names it. In a list it has no schema of its own.
#[derive(Serialize)]
pub struct TreeDoc<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<&'static str>,
    pub tree_id: &'a str,
    pub endpoint: &'a str,
    pub reference: &'a str,
}

#[derive(Serialize)]
pub struct GroupDoc<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<&'static str>,
    pub group: &'a str,
    pub tree_id: &'a str,
}

#[derive(Serialize)]
pub struct BuildDoc<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<&'static str>,
    pub version_id: &'a str,
    pub note: &'a str,
}

#[derive(Serialize)]
pub struct NodeDoc<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<&'static str>,
    pub ak_name: &'a str,
    pub group: &'a str,
}

#[derive(Serialize)]
pub struct EnrollmentDoc<'a> {
    pub node_id: &'a str,
    pub source: &'a str,
}

/// The answer to `GET /v1/nodes/<ak_name>`: `group` is null for a key
/// that is in no group, and `enrollment` for one that did not enroll.
#[derive(Serialize)]
pub struct NodeStateDoc<'a> {
    pub schema: &'static str,
    pub ak_name: &'a str,
    pub group: Option<&'a str>,
    pub enrollment: Option<EnrollmentDoc<'a>>,
}

impl NodeState {
    pub fn doc(&self, schema: &'static str) -> NodeStateDoc<'_> {
        NodeStateDoc {
            schema,
            ak_name: &self.ak_name,
            group: self.group.as_deref(),
            enrollment: self.enrollment.as_ref().map(|e| EnrollmentDoc {
                node_id: &e.node_id,
                source: &e.source,
            }),
        }
    }
}

impl Tree {
    pub fn doc(&self, schema: Option<&'static str>) -> TreeDoc<'_> {
        TreeDoc {
            schema,
            tree_id: &self.tree_id,
            endpoint: &self.endpoint,
            reference: &self.reference,
        }
    }
}

impl Group {
    pub fn doc(&self, schema: Option<&'static str>) -> GroupDoc<'_> {
        GroupDoc {
            schema,
            group: &self.name,
            tree_id: &self.tree_id,
        }
    }
}

#[derive(Serialize)]
pub struct MachineDoc<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<&'static str>,
    pub ek_name: &'a str,
    pub node_id: &'a str,
}

#[derive(Serialize)]
pub struct MachinesDoc<'a> {
    pub schema: &'static str,
    pub machines: Vec<MachineDoc<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<&'a str>,
}

/// What the tenant puts in the trust policy of its role: who assumes
/// it and under which external ID.
#[derive(Clone, Copy)]
pub struct AwsTrust<'a> {
    pub external_id: &'a str,
    /// The backend's AWS principal, where its policy names it.
    pub principal: Option<&'a str>,
}

#[derive(Serialize)]
pub struct AwsAccountDoc<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<&'static str>,
    pub account: &'a str,
    pub role: &'a str,
    pub regions: &'a [String],
    pub image_ids: &'a [String],
    pub require_tags: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal: Option<&'a str>,
}

#[derive(Serialize)]
pub struct AwsAccountsDoc<'a> {
    pub schema: &'static str,
    pub accounts: Vec<AwsAccountDoc<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<&'a str>,
}

impl AwsAccount {
    /// The record alone for an entry of a list, and with the trust for
    /// a record a call names.
    pub fn doc<'a>(&'a self, one: Option<AwsTrust<'a>>) -> AwsAccountDoc<'a> {
        AwsAccountDoc {
            schema: one.map(|_| AWS_ACCOUNT_SCHEMA),
            account: &self.account,
            role: &self.role,
            regions: &self.regions,
            image_ids: &self.image_ids,
            require_tags: &self.require_tags,
            external_id: one.map(|trust| trust.external_id),
            principal: one.and_then(|trust| trust.principal),
        }
    }
}

impl Machine {
    pub fn doc(&self, schema: Option<&'static str>) -> MachineDoc<'_> {
        MachineDoc {
            schema,
            ek_name: &self.ek_name,
            node_id: &self.node_id,
        }
    }
}

impl Build {
    pub fn doc(&self, schema: Option<&'static str>) -> BuildDoc<'_> {
        BuildDoc {
            schema,
            version_id: &self.version_id,
            note: &self.note,
        }
    }
}

impl Node {
    pub fn doc(&self, schema: Option<&'static str>) -> NodeDoc<'_> {
        NodeDoc {
            schema,
            ak_name: &self.ak_name,
            group: &self.group,
        }
    }
}

/// A tenant token as a reply names it. `token` is there in the reply
/// to the call that made the token and in no other.
#[derive(Serialize)]
pub struct TenantTokenDoc<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<&'static str>,
    pub token_sha256: &'a str,
    pub source: &'static str,
    pub put_by: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<&'a str>,
}

impl TenantToken {
    pub fn doc<'a>(
        &'a self,
        schema: Option<&'static str>,
        token: Option<&'a str>,
    ) -> TenantTokenDoc<'a> {
        TenantTokenDoc {
            schema,
            token_sha256: &self.token_sha256,
            source: self.source.as_str(),
            put_by: &self.put_by,
            token,
        }
    }
}

#[derive(Serialize)]
pub struct TenantTokensDoc<'a> {
    pub schema: &'static str,
    pub tokens: Vec<TenantTokenDoc<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<&'a str>,
}

/// A list reply. `next` is the name to ask for the rest after, and is
/// there only when the list was cut at LIST_MAX entries.
#[derive(Serialize)]
pub struct TreesDoc<'a> {
    pub schema: &'static str,
    pub trees: Vec<TreeDoc<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<&'a str>,
}

#[derive(Serialize)]
pub struct GroupsDoc<'a> {
    pub schema: &'static str,
    pub groups: Vec<GroupDoc<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<&'a str>,
}

#[derive(Serialize)]
pub struct BuildsDoc<'a> {
    pub schema: &'static str,
    pub builds: Vec<BuildDoc<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<&'a str>,
}

#[derive(Serialize)]
pub struct NodesDoc<'a> {
    pub schema: &'static str,
    pub nodes: Vec<NodeDoc<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<&'a str>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ak() -> String {
        format!("000b{}", "a".repeat(64))
    }

    const TOKEN: &str = "YWNtZS10ZW5hbnQtdG9rZW4tMDE";

    fn query() -> String {
        format!(
            r#"{{"schema":"shirudo.tree.query/1","ak_name":"{}","tenant_token":"{TOKEN}"}}"#,
            ak()
        )
    }

    #[test]
    fn a_query_parses() {
        let parsed = Query {
            ak_name: ak(),
            token_sha256: token_sha256(TOKEN),
        };
        assert_eq!(parse_query(query().as_bytes()).unwrap(), parsed);
        // White space is JSON's, and the order of the keys is free.
        let spaced = format!(
            "{{ \"tenant_token\" : \"{TOKEN}\", \"ak_name\" : \"{}\",\n \"schema\" : \"shirudo.tree.query/1\" }}\n",
            ak()
        );
        assert_eq!(parse_query(spaced.as_bytes()).unwrap(), parsed);
        // The token is not kept, in the query or in its form for a log.
        assert!(!format!("{parsed:?}").contains(TOKEN));
    }

    #[test]
    fn a_query_is_refused_for_what_it_does_not_know() {
        let good = query();
        for bad in [
            good.replace("query/1", "query/2"),
            good.replace("shirudo.tree.query/1", "shirudo.enroll.request/1"),
            good.replace(r#""schema":"shirudo.tree.query/1","#, ""),
            good.replace(r#"{"schema""#, r#"{"tenant":"acme","schema""#),
            good.replace(
                r#"{"schema""#,
                r#"{"schema":"shirudo.tree.query/1","schema""#,
            ),
            good.replace(r#","ak_name""#, r#","ak_name":"000b","ak_name""#),
            good.replace("000ba", "000Ba"),
            good.replace("000ba", "000ca"),
            good.replace(&ak(), &ak()[..66]),
            good.replace(&ak(), &format!("{}00", ak())),
            good.replace(&format!("\"{}\"", ak()), "null"),
            good.replace(&format!("\"{}\"", ak()), "7"),
            good.replace(&format!(r#","tenant_token":"{TOKEN}""#), ""),
            good.replace(&format!(r#""{TOKEN}""#), "null"),
            good.replace(TOKEN, &TOKEN[..21]),
            good.replace(TOKEN, &"A".repeat(257)),
            good.replace(TOKEN, "YWNtZS10ZW5hbnQ dG9rZW4tMDE"),
            format!("{good}{good}"),
            format!("[{good}]"),
            // The members in their order, without their names.
            format!(r#"["shirudo.tree.query/1","{}"]"#, ak()),
            String::new(),
            "null".into(),
            "{".into(),
        ] {
            assert!(parse_query(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(parse_query(&[0xff, 0xfe]).is_err());
        let padded = format!("{good}{}", " ".repeat(QUERY_MAX));
        assert!(parse_query(padded.as_bytes()).is_err());
    }

    #[test]
    fn an_assignment_is_written_as_documented() {
        let tree = Tree {
            tree_id: "fleet-base".into(),
            endpoint: "oci://registry.example.com/shirudo/fleet-base".into(),
            reference: "stable".into(),
        };
        assert_eq!(
            serde_json::to_string(&Assignment::of(Some(&tree))).unwrap(),
            concat!(
                r#"{"schema":"shirudo.tree.assignment/1","status":"assigned","#,
                r#""tree_id":"fleet-base","#,
                r#""endpoint":"oci://registry.example.com/shirudo/fleet-base","#,
                r#""reference":"stable"}"#
            )
        );
        assert_eq!(
            serde_json::to_string(&Assignment::of(None)).unwrap(),
            r#"{"schema":"shirudo.tree.assignment/1","status":"unassigned"}"#
        );
    }

    #[test]
    fn the_largest_assignment_fits_a_reply() {
        let tree = Tree {
            tree_id: "t".repeat(names::TREE_ID_MAX),
            endpoint: format!("oci://h/{}", "r".repeat(names::ENDPOINT_MAX - 8)),
            reference: "r".repeat(names::REFERENCE_MAX),
        };
        assert!(names::is_endpoint(&tree.endpoint));
        let reply = serde_json::to_vec(&Assignment::of(Some(&tree))).unwrap();
        assert!(reply.len() <= ASSIGNMENT_MAX, "{}", reply.len());
    }

    const TREE: &str = r#"{"schema":"shirudo.tree.record/1","endpoint":"oci://registry.example.com/shirudo/fleet-base","reference":"stable"}"#;

    #[test]
    fn a_tree_record_parses() {
        let tree = parse_tree("fleet-base", TREE.as_bytes()).unwrap();
        assert_eq!(tree.tree_id, "fleet-base");
        assert_eq!(
            tree.endpoint,
            "oci://registry.example.com/shirudo/fleet-base"
        );
        assert_eq!(tree.reference, "stable");
        // What a reply gave can be put back under the same name.
        let reply = serde_json::to_vec(&tree.doc(Some(TREE_SCHEMA))).unwrap();
        assert_eq!(parse_tree("fleet-base", &reply).unwrap(), tree);
        assert!(parse_tree("fleet-other", &reply).is_err());
    }

    #[test]
    fn a_tree_record_is_checked_field_by_field() {
        for bad in [
            TREE.replace("record/1", "record/2"),
            TREE.replace("shirudo.tree.record/1", "shirudo.tree.group/1"),
            TREE.replace(r#","reference":"stable""#, ""),
            TREE.replace(r#","reference":"stable""#, r#","reference":null"#),
            TREE.replace(
                r#","reference":"stable""#,
                r#","reference":"stable","tenant":"acme""#,
            ),
            TREE.replace(
                r#","reference":"stable""#,
                r#","reference":"stable","reference":"other""#,
            ),
            TREE.replace(r#""reference":"stable""#, r#""reference":"a/b""#),
            TREE.replace(r#""reference":"stable""#, r#""reference":"""#),
            TREE.replace("oci://", "https://"),
            TREE.replace("/shirudo/fleet-base", ""),
            TREE.replace("/shirudo/fleet-base", "/shirudo/../fleet-base"),
            TREE.replace(r#"{"schema""#, r#"{"tree_id":null,"schema""#),
            r#"["shirudo.tree.record/1","fleet-base","oci://h/r","stable"]"#.to_string(),
            format!("{TREE}{}", " ".repeat(RECORD_MAX)),
            String::new(),
        ] {
            assert!(parse_tree("fleet-base", bad.as_bytes()).is_err(), "{bad}");
        }
        for name in ["", ".x", "a/b", &"t".repeat(128)] {
            assert!(parse_tree(name, TREE.as_bytes()).is_err(), "{name:?}");
        }
    }

    #[test]
    fn a_build_parses_and_is_checked() {
        let id = "c".repeat(64);
        let doc = r#"{"schema":"shirudo.tree.build/1","note":"shirudo 2026.11"}"#;
        let build = parse_build(&id, doc.as_bytes()).unwrap();
        assert_eq!(build.note, "shirudo 2026.11");
        let reply = serde_json::to_string(&build.doc(Some(BUILD_SCHEMA))).unwrap();
        assert_eq!(
            reply,
            format!(
                r#"{{"schema":"shirudo.tree.build/1","version_id":"{id}","note":"shirudo 2026.11"}}"#
            )
        );
        assert_eq!(parse_build(&id, reply.as_bytes()).unwrap(), build);
        assert!(parse_build(&"d".repeat(64), reply.as_bytes()).is_err());
        // A note is optional.
        let bare = parse_build(&id, br#"{"schema":"shirudo.tree.build/1"}"#).unwrap();
        assert_eq!(bare.note, "");
        for bad in [
            doc.replace("build/1", "group/1"),
            doc.replace(r#""note""#, r#""tenant":"acme","note""#),
            doc.replace("shirudo 2026.11", r"a	b"),
            doc.replace("shirudo 2026.11", &"n".repeat(257)),
            doc.replace(r#""shirudo 2026.11""#, "7"),
        ] {
            assert!(parse_build(&id, bad.as_bytes()).is_err(), "{bad}");
        }
        for name in ["", &"c".repeat(63), &"C".repeat(64), &"g".repeat(64)] {
            assert!(parse_build(name, doc.as_bytes()).is_err(), "{name:?}");
        }
    }

    #[test]
    fn a_machine_parses_and_is_checked() {
        let ek = format!("000b{}", "5d".repeat(32));
        let doc = r#"{"schema":"shirudo.tree.machine/1","node_id":"rack3-node07"}"#;
        let machine = parse_machine(&ek, doc.as_bytes()).unwrap();
        assert_eq!(machine.node_id, "rack3-node07");
        let reply = serde_json::to_string(&machine.doc(Some(MACHINE_SCHEMA))).unwrap();
        assert_eq!(
            reply,
            format!(
                r#"{{"schema":"shirudo.tree.machine/1","ek_name":"{ek}","node_id":"rack3-node07"}}"#
            )
        );
        assert_eq!(parse_machine(&ek, reply.as_bytes()).unwrap(), machine);
        let other = format!("000b{}", "5e".repeat(32));
        assert!(parse_machine(&other, reply.as_bytes()).is_err());
        for bad in [
            doc.replace("machine/1", "node/1"),
            doc.replace(r#","node_id":"rack3-node07""#, ""),
            doc.replace(r#""node_id""#, r#""tenant":"acme","node_id""#),
            doc.replace("rack3-node07", ""),
            doc.replace("rack3-node07", r"a	b"),
            doc.replace("rack3-node07", &"n".repeat(256)),
            doc.replace(r#""rack3-node07""#, "7"),
        ] {
            assert!(parse_machine(&ek, bad.as_bytes()).is_err(), "{bad}");
        }
        for name in [
            "",
            &ek[..67],
            &ek.to_uppercase(),
            &format!("000c{}", &ek[4..]),
        ] {
            assert!(parse_machine(name, doc.as_bytes()).is_err(), "{name:?}");
        }
    }

    #[test]
    fn a_group_parses_and_is_checked() {
        let doc = r#"{"schema":"shirudo.tree.group/1","tree_id":"fleet-base"}"#;
        let group = parse_group("prod", doc.as_bytes()).unwrap();
        assert_eq!(
            (group.name.as_str(), group.tree_id.as_str()),
            ("prod", "fleet-base")
        );
        let reply = serde_json::to_string(&group.doc(Some(GROUP_SCHEMA))).unwrap();
        assert_eq!(
            reply,
            r#"{"schema":"shirudo.tree.group/1","group":"prod","tree_id":"fleet-base"}"#
        );
        assert_eq!(parse_group("prod", reply.as_bytes()).unwrap(), group);
        assert!(parse_group("canary", reply.as_bytes()).is_err());
        for bad in [
            doc.replace("group/1", "node/1"),
            doc.replace("fleet-base", ".fleet"),
            doc.replace(r#","tree_id":"fleet-base""#, ""),
            doc.replace(r#""tree_id""#, r#""tree_id":"a","tree_id""#),
            doc.replace(r#"{"schema""#, r#"{"endpoint":"oci://h/r","schema""#),
            r#"["shirudo.tree.group/1","prod","fleet-base"]"#.to_string(),
        ] {
            assert!(parse_group("prod", bad.as_bytes()).is_err(), "{bad}");
        }
        for name in ["", "Prod", "-prod", &"g".repeat(64)] {
            assert!(parse_group(name, doc.as_bytes()).is_err(), "{name:?}");
        }
    }

    #[test]
    fn a_node_parses_and_is_checked() {
        let doc = r#"{"schema":"shirudo.tree.node/1","group":"prod"}"#;
        let node = parse_node(&ak(), doc.as_bytes()).unwrap();
        assert_eq!(
            (node.ak_name.as_str(), node.group.as_str()),
            (ak().as_str(), "prod")
        );
        let reply = serde_json::to_vec(&node.doc(Some(NODE_SCHEMA))).unwrap();
        assert_eq!(parse_node(&ak(), &reply).unwrap(), node);
        let other = format!("000b{}", "b".repeat(64));
        assert!(parse_node(&other, &reply).is_err());
        for bad in [
            doc.replace("node/1", "group/1"),
            doc.replace(r#""group":"prod""#, r#""group":"Prod""#),
            doc.replace(r#","group":"prod""#, ""),
            doc.replace(r#""group":"prod""#, r#""group":"prod","tenant":"acme""#),
            format!(r#"["shirudo.tree.node/1","{}","prod"]"#, ak()),
        ] {
            assert!(parse_node(&ak(), bad.as_bytes()).is_err(), "{bad}");
        }
        for name in ["", "000b", &ak().to_uppercase(), &ak()[..66]] {
            assert!(parse_node(name, doc.as_bytes()).is_err(), "{name:?}");
        }
    }

    #[test]
    fn a_tenant_token_is_written_as_documented() {
        let entry = TenantToken {
            token_sha256: "4e".repeat(32),
            source: Source::Operator,
            put_by: "alice@example.com".into(),
        };
        // The reply to the call that made it, and to no other.
        assert_eq!(
            serde_json::to_string(&entry.doc(Some(TENANT_TOKEN_SCHEMA), Some(TOKEN))).unwrap(),
            format!(
                concat!(
                    r#"{{"schema":"shirudo.tree.tenant-token/1","token_sha256":"{}","#,
                    r#""source":"operator","put_by":"alice@example.com","token":"{}"}}"#
                ),
                "4e".repeat(32),
                TOKEN
            )
        );
        let read = serde_json::to_string(&entry.doc(Some(TENANT_TOKEN_SCHEMA), None)).unwrap();
        assert!(!read.contains("\"token\""), "{read}");
        let loaded = TenantToken {
            source: Source::Policy,
            put_by: String::new(),
            ..entry.clone()
        };
        let list = TenantTokensDoc {
            schema: TENANT_TOKENS_SCHEMA,
            tokens: vec![loaded.doc(None, None)],
            next: Some(&loaded.token_sha256),
        };
        assert_eq!(
            serde_json::to_string(&list).unwrap(),
            format!(
                concat!(
                    r#"{{"schema":"shirudo.tree.tenant-tokens/1","tokens":[{{"token_sha256":"{0}","#,
                    r#""source":"policy","put_by":""}}],"next":"{0}"}}"#
                ),
                "4e".repeat(32)
            )
        );
        for source in [Source::Policy, Source::Operator] {
            assert_eq!(Source::parse(source.as_str()), Some(source));
        }
        assert_eq!(Source::parse("Operator"), None);
        assert_eq!(Source::parse(""), None);
        // What the enrollment service asks the table for.
        assert_eq!(Source::Operator.as_str(), crate::bindings::OPERATOR_SOURCE);
    }

    #[test]
    fn a_list_names_what_follows_it() {
        let tree = Tree {
            tree_id: "fleet-base".into(),
            endpoint: "oci://h/r".into(),
            reference: "stable".into(),
        };
        let cut = TreesDoc {
            schema: TREES_SCHEMA,
            trees: vec![tree.doc(None)],
            next: Some("fleet-base"),
        };
        assert_eq!(
            serde_json::to_string(&cut).unwrap(),
            concat!(
                r#"{"schema":"shirudo.tree.records/1","trees":[{"tree_id":"fleet-base","#,
                r#""endpoint":"oci://h/r","reference":"stable"}],"next":"fleet-base"}"#
            )
        );
        let whole = NodesDoc {
            schema: NODES_SCHEMA,
            nodes: Vec::new(),
            next: None,
        };
        assert_eq!(
            serde_json::to_string(&whole).unwrap(),
            r#"{"schema":"shirudo.tree.nodes/1","nodes":[]}"#
        );
    }
}

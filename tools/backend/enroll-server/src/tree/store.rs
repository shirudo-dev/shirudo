// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the tree service keeps in ClickHouse: it reads and inserts
//! into shirudo.trees, shirudo.deploy_groups, shirudo.node_groups,
//! shirudo.tenant_tokens and shirudo.expected_builds, inserts into
//! shirudo.tree_changes and reads shirudo.enrollments. It needs no
//! other grant.
//!
//! A row is replaced by a newer one of its name and never updated. A
//! delete puts the row again with `removed` set. Every statement is
//! fixed text, and a value goes in as a query parameter or as a
//! JSONEachRow row.

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use super::jwt::{Caller, Federated, Identity};
use super::names;
use super::proto::{
    self, AwsAccount, Build, ENROLLMENT_LABEL_MAX, Enrollment, Group, MEMBERSHIPS_MAX, Machine,
    Membership, Node, NodeState, OPERATOR_TOKENS_MAX, Query, ROLE_OWNER, Source, TenantToken, Tree,
};
use crate::clickhouse::{
    ChError, ClickHouse, Page, array_param, at_most_one, json_of, map_param, not_ours, page,
    parse_rows,
};
use crate::policy::{is_node_id, new_tenant_token, token_sha256, unique_map};
use crate::{hex, tpm};
use zeroize::Zeroizing;

/// The tree a node follows: its group's tree, in the tenant the key is
/// bound in, which has to be the tenant it enrolled into and the tenant
/// of the token it sent.
pub const ASSIGNMENT: &str = "SELECT g.tree_id AS tree_id, t.endpoint AS endpoint, \
     t.reference AS reference \
     FROM (SELECT tenant, deploy_group FROM shirudo.node_groups FINAL \
     WHERE ak_name = {name:String} AND removed = 0) AS n \
     INNER JOIN (SELECT tenant FROM shirudo.enrollments FINAL \
     WHERE ak_name = {name:String}) AS e ON e.tenant = n.tenant \
     INNER JOIN (SELECT tenant FROM shirudo.tenant_tokens FINAL \
     WHERE token_sha256 = {token:String} AND removed = 0) AS k ON k.tenant = n.tenant \
     INNER JOIN (SELECT tenant, name, tree_id FROM shirudo.deploy_groups FINAL \
     WHERE removed = 0) AS g ON g.tenant = n.tenant AND g.name = n.deploy_group \
     INNER JOIN (SELECT tenant, tree_id, endpoint, reference FROM shirudo.trees FINAL \
     WHERE removed = 0) AS t ON t.tenant = g.tenant AND t.tree_id = g.tree_id \
     FORMAT JSONEachRow";

pub const GET_TREE: &str = "SELECT tree_id, endpoint, reference FROM shirudo.trees FINAL \
     WHERE tenant = {tenant:String} AND tree_id = {name:String} AND removed = 0 \
     FORMAT JSONEachRow";

pub const LIST_TREES: &str = "SELECT tree_id, endpoint, reference FROM shirudo.trees FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 AND tree_id > {after:String} \
     ORDER BY tree_id LIMIT {limit:UInt32} FORMAT JSONEachRow";

/// The tenant's trees whose endpoint starts as `under` does.
pub const LIST_TREES_UNDER: &str = "SELECT tree_id, endpoint, reference FROM shirudo.trees FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 AND tree_id > {after:String} \
     AND startsWith(endpoint, {under:String}) \
     ORDER BY tree_id LIMIT {limit:UInt32} FORMAT JSONEachRow";

/// A group of the tenant that names the tree, if any.
pub const TREE_USED: &str = "SELECT name FROM shirudo.deploy_groups FINAL \
     WHERE tenant = {tenant:String} AND tree_id = {name:String} AND removed = 0 \
     LIMIT 1 FORMAT JSONEachRow";

/// Each put is later than the row it replaces, whatever the clock did
/// in between, as jobs/labels-put orders its puts.
pub const PUT_TREE: &str = "INSERT INTO shirudo.trees \
     (tenant, tree_id, endpoint, reference, removed, put_by, put_at) \
     SELECT {tenant:String}, {name:String}, {endpoint:String}, {reference:String}, \
     {removed:UInt8}, {by:String}, greatest(now64(3), (SELECT max(put_at) FROM shirudo.trees \
     WHERE tenant = {tenant:String} AND tree_id = {name:String}) + toIntervalMillisecond(1))";

pub const GET_GROUP: &str = "SELECT name, tree_id FROM shirudo.deploy_groups FINAL \
     WHERE tenant = {tenant:String} AND name = {name:String} AND removed = 0 \
     FORMAT JSONEachRow";

pub const LIST_GROUPS: &str = "SELECT name, tree_id FROM shirudo.deploy_groups FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 AND name > {after:String} \
     ORDER BY name LIMIT {limit:UInt32} FORMAT JSONEachRow";

pub const GET_BUILD: &str = "SELECT version_id, note FROM shirudo.expected_builds FINAL \
     WHERE tenant = {tenant:String} AND version_id = {name:String} AND removed = 0 \
     FORMAT JSONEachRow";

pub const LIST_BUILDS: &str = "SELECT version_id, note FROM shirudo.expected_builds FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 AND version_id > {after:String} \
     ORDER BY version_id LIMIT {limit:UInt32} FORMAT JSONEachRow";

pub const PUT_BUILD: &str = "INSERT INTO shirudo.expected_builds \
     (tenant, version_id, note, removed, put_by, put_at) \
     SELECT {tenant:String}, {name:String}, {note:String}, {removed:UInt8}, {by:String}, \
     greatest(now64(3), (SELECT max(put_at) FROM shirudo.expected_builds \
     WHERE tenant = {tenant:String} AND version_id = {name:String}) + toIntervalMillisecond(1))";

/// A machine by its key, whichever tenant claims it. The table has one
/// row per key.
pub const GET_MACHINE: &str = "SELECT ek_name, tenant, node_id FROM shirudo.tenant_machines FINAL \
     WHERE ek_name = {name:String} AND tenant = {tenant:String} AND removed = 0 \
     FORMAT JSONEachRow";

pub const LIST_MACHINES: &str = "SELECT ek_name, tenant, node_id FROM shirudo.tenant_machines FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 AND ek_name > {after:String} \
     ORDER BY ek_name LIMIT {limit:UInt32} FORMAT JSONEachRow";

pub const COUNT_MACHINES: &str = "SELECT toUInt32(count()) AS machines \
     FROM shirudo.tenant_machines FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 FORMAT JSONEachRow";

pub const PUT_MACHINE: &str = "INSERT INTO shirudo.tenant_machines \
     (ek_name, tenant, node_id, removed, put_by, put_at) \
     SELECT {name:String}, {tenant:String}, {node:String}, {removed:UInt8}, {by:String}, \
     greatest(now64(3), (SELECT max(put_at) FROM shirudo.tenant_machines \
     WHERE ek_name = {name:String} AND tenant = {tenant:String}) + toIntervalMillisecond(1))";

pub const GET_AWS_ACCOUNT: &str = "SELECT account, tenant, role, regions, image_ids, require_tags \
     FROM shirudo.tenant_aws_accounts FINAL \
     WHERE account = {name:String} AND tenant = {tenant:String} AND removed = 0 \
     FORMAT JSONEachRow";

pub const LIST_AWS_ACCOUNTS: &str = "SELECT account, tenant, role, regions, image_ids, require_tags \
     FROM shirudo.tenant_aws_accounts FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 AND account > {after:String} \
     ORDER BY account LIMIT {limit:UInt32} FORMAT JSONEachRow";

pub const COUNT_AWS_ACCOUNTS: &str = "SELECT toUInt32(count()) AS accounts \
     FROM shirudo.tenant_aws_accounts FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 FORMAT JSONEachRow";

pub const PUT_AWS_ACCOUNT: &str = "INSERT INTO shirudo.tenant_aws_accounts \
     (account, tenant, role, regions, image_ids, require_tags, removed, put_by, put_at) \
     SELECT {name:String}, {tenant:String}, {role:String}, \
     {regions:Array(String)}, {images:Array(String)}, {tags:Map(String, String)}, \
     {removed:UInt8}, {by:String}, \
     greatest(now64(3), (SELECT max(put_at) FROM shirudo.tenant_aws_accounts \
     WHERE account = {name:String} AND tenant = {tenant:String}) + toIntervalMillisecond(1))";

/// A node of the tenant that is in the group, if any.
pub const GROUP_USED: &str = "SELECT ak_name FROM shirudo.node_groups FINAL \
     WHERE tenant = {tenant:String} AND deploy_group = {name:String} AND removed = 0 \
     LIMIT 1 FORMAT JSONEachRow";

pub const PUT_GROUP: &str = "INSERT INTO shirudo.deploy_groups \
     (tenant, name, tree_id, removed, put_by, put_at) \
     SELECT {tenant:String}, {name:String}, {tree_id:String}, {removed:UInt8}, {by:String}, \
     greatest(now64(3), (SELECT max(put_at) FROM shirudo.deploy_groups \
     WHERE tenant = {tenant:String} AND name = {name:String}) + toIntervalMillisecond(1))";

/// The tenant a key enrolled into, if it did, with the node's name and
/// what vouched for the key.
pub const ENROLLED_IN: &str = "SELECT tenant, node_id, source FROM shirudo.enrollments FINAL \
     WHERE ak_name = {name:String} FORMAT JSONEachRow";

/// A key's binding in whichever tenant holds it: the table has one row
/// per key.
pub const GET_NODE: &str = "SELECT ak_name, tenant, deploy_group FROM shirudo.node_groups FINAL \
     WHERE ak_name = {name:String} AND removed = 0 FORMAT JSONEachRow";

pub const LIST_NODES: &str = "SELECT ak_name, tenant, deploy_group FROM shirudo.node_groups FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 AND ak_name > {after:String} \
     ORDER BY ak_name LIMIT {limit:UInt32} FORMAT JSONEachRow";

pub const PUT_NODE: &str = "INSERT INTO shirudo.node_groups \
     (ak_name, tenant, deploy_group, removed, put_by, put_at) \
     SELECT {name:String}, {tenant:String}, {group:String}, {removed:UInt8}, {by:String}, \
     greatest(now64(3), (SELECT max(put_at) FROM shirudo.node_groups \
     WHERE ak_name = {name:String}) + toIntervalMillisecond(1))";

/// A token of the tenant by its digest, whoever put it. The table has
/// one row per digest.
pub const GET_TOKEN: &str = "SELECT token_sha256, source, put_by FROM shirudo.tenant_tokens FINAL \
     WHERE tenant = {tenant:String} AND token_sha256 = {name:String} AND removed = 0 \
     FORMAT JSONEachRow";

pub const LIST_TOKENS: &str = "SELECT token_sha256, source, put_by \
     FROM shirudo.tenant_tokens FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 AND token_sha256 > {after:String} \
     ORDER BY token_sha256 LIMIT {limit:UInt32} FORMAT JSONEachRow";

/// How many of the tenant's tokens were put from that source.
pub const COUNT_TOKENS: &str = "SELECT toUInt32(count()) AS tokens \
     FROM shirudo.tenant_tokens FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 AND source = {source:String} \
     FORMAT JSONEachRow";

/// As PUT_TREE orders its puts. The table has one row per digest, so
/// the newest put of a digest is the one FINAL keeps, tenants-put's
/// among them.
pub const PUT_TOKEN: &str = "INSERT INTO shirudo.tenant_tokens \
     (token_sha256, tenant, removed, source, put_by, put_at) \
     SELECT {name:String}, {tenant:String}, {removed:UInt8}, {source:String}, {by:String}, \
     greatest(now64(3), (SELECT max(put_at) FROM shirudo.tenant_tokens \
     WHERE token_sha256 = {name:String}) + toIntervalMillisecond(1))";

/// The account's row, if it has logged in before.
pub const GET_USER: &str = "SELECT sub FROM shirudo.users FINAL \
     WHERE sub = {name:String} LIMIT 1 FORMAT JSONEachRow";

pub const PUT_USER: &str = "INSERT INTO shirudo.users \
     (sub, connector_id, user_id, operator) FORMAT JSONEachRow";

/// Who a tenant the service made was made for.
pub const GET_TENANT: &str = "SELECT created_by FROM shirudo.tenants FINAL \
     WHERE tenant = {name:String} FORMAT JSONEachRow";

/// How many tenants the service has made.
pub const COUNT_TENANTS: &str = "SELECT toUInt32(count()) AS tenants \
     FROM shirudo.tenants FINAL FORMAT JSONEachRow";

pub const PUT_TENANT: &str = "INSERT INTO shirudo.tenants \
     (tenant, created_by) FORMAT JSONEachRow";

/// The tenants an account acts in.
pub const LIST_MEMBERSHIPS: &str = "SELECT tenant, role FROM shirudo.tenant_members FINAL \
     WHERE sub = {name:String} AND removed = 0 \
     ORDER BY tenant LIMIT {limit:UInt32} FORMAT JSONEachRow";

pub const PUT_MEMBER: &str = "INSERT INTO shirudo.tenant_members \
     (sub, tenant, role, put_by) FORMAT JSONEachRow";

pub const LOG_CHANGE: &str = "INSERT INTO shirudo.tree_changes \
     (tenant, operator, action, subject, value) FORMAT JSONEachRow";

/// Why a change was not made.
#[derive(Debug)]
pub enum Failure {
    /// The row, or the tree or group it must name, is not in the
    /// caller's tenant.
    Missing,
    /// A group names the tree, a node is in the group, or another
    /// tenant claims the machine.
    InUse,
    /// The key did not enroll into the caller's tenant.
    NotEnrolled,
    /// The tenant has a tree of that name at another endpoint or
    /// reference, and the caller asked not to replace one.
    Elsewhere,
    /// The tenant has as many tokens made for its operators as it may.
    TooMany,
    /// The tenant claims as many machines as it may.
    TooManyMachines,
    /// The tenant registers as many AWS accounts as it may.
    TooManyAwsAccounts,
    /// The token is one the enrollment service's policy names, which
    /// only that file retires.
    InPolicy,
    /// The service has made as many tenants as its policy lets it.
    Full,
    /// The tenant an account would get was made for another.
    Taken,
    Unavailable(ChError),
}

impl From<ChError> for Failure {
    fn from(e: ChError) -> Failure {
        Failure::Unavailable(e)
    }
}

#[derive(Deserialize)]
struct TreeRow {
    tree_id: String,
    endpoint: String,
    reference: String,
}

#[derive(Deserialize)]
struct GroupRow {
    name: String,
    tree_id: String,
}

#[derive(Deserialize)]
struct MachineRow {
    ek_name: String,
    tenant: String,
    node_id: String,
}

/// A machine with the tenant that claims it.
struct Claimed {
    tenant: String,
    machine: Machine,
}

impl TryFrom<MachineRow> for Claimed {
    type Error = ChError;

    fn try_from(row: MachineRow) -> Result<Claimed, ChError> {
        if !tpm::is_ek_name(&row.ek_name)
            || !names::is_name(&row.tenant)
            || !is_node_id(&row.node_id)
        {
            return Err(not_ours("tenant_machines"));
        }
        Ok(Claimed {
            tenant: row.tenant,
            machine: Machine {
                ek_name: row.ek_name,
                node_id: row.node_id,
            },
        })
    }
}

#[derive(Deserialize)]
struct MachinesRow {
    machines: u32,
}

#[derive(Serialize)]
struct MachineValue<'a> {
    node_id: &'a str,
}

#[derive(Deserialize)]
struct AwsAccountRow {
    account: String,
    tenant: String,
    role: String,
    regions: Vec<String>,
    image_ids: Vec<String>,
    #[serde(deserialize_with = "unique_map")]
    require_tags: BTreeMap<String, String>,
}

/// An AWS account with the tenant that registers it.
struct Registered {
    tenant: String,
    record: AwsAccount,
}

impl TryFrom<AwsAccountRow> for Registered {
    type Error = ChError;

    fn try_from(row: AwsAccountRow) -> Result<Registered, ChError> {
        let record = AwsAccount {
            account: row.account,
            role: row.role,
            regions: row.regions,
            image_ids: row.image_ids,
            require_tags: row.require_tags,
        };
        if !names::is_name(&row.tenant) || record.check().is_err() {
            return Err(not_ours("tenant_aws_accounts"));
        }
        Ok(Registered {
            tenant: row.tenant,
            record,
        })
    }
}

#[derive(Deserialize)]
struct AwsAccountsRow {
    accounts: u32,
}

#[derive(Serialize)]
struct AwsAccountValue<'a> {
    role: &'a str,
    regions: &'a [String],
    image_ids: &'a [String],
    require_tags: &'a BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct BuildRow {
    version_id: String,
    note: String,
}

#[derive(Deserialize)]
struct NodeRow {
    ak_name: String,
    tenant: String,
    deploy_group: String,
}

#[derive(Deserialize)]
struct TokenRow {
    token_sha256: String,
    source: String,
    put_by: String,
}

#[derive(Deserialize)]
struct CountRow {
    tokens: u32,
}

#[derive(Deserialize)]
struct TenantCount {
    tenants: u32,
}

#[derive(Deserialize)]
struct CreatedBy {
    created_by: String,
}

#[derive(Serialize)]
struct UserRow<'a> {
    sub: &'a str,
    connector_id: &'a str,
    user_id: &'a str,
    operator: &'a str,
}

#[derive(Serialize)]
struct TenantRow<'a> {
    tenant: &'a str,
    created_by: &'a str,
}

#[derive(Serialize)]
struct MemberRow<'a> {
    sub: &'a str,
    tenant: &'a str,
    role: &'a str,
    put_by: &'a str,
}

#[derive(Serialize)]
struct MemberValue<'a> {
    role: &'a str,
}

#[derive(Deserialize)]
struct MembershipRow {
    tenant: String,
    role: String,
}

impl TryFrom<MembershipRow> for Membership {
    type Error = ChError;

    fn try_from(row: MembershipRow) -> Result<Membership, ChError> {
        if names::is_name(&row.tenant) && names::is_name(&row.role) {
            Ok(Membership {
                tenant: row.tenant,
                role: row.role,
            })
        } else {
            Err(not_ours("tenant_members"))
        }
    }
}

/// An account that logs in for the first time, and the tenant to make
/// for it.
pub struct Signup<'a> {
    pub account: &'a Federated,
    pub tenant: &'a str,
    /// The tenants the service makes at most.
    pub max_tenants: u32,
}

#[derive(Serialize)]
struct ChangeRow<'a> {
    tenant: &'a str,
    operator: &'a str,
    action: &'static str,
    subject: &'a str,
    value: String,
}

#[derive(Serialize)]
struct TreeValue<'a> {
    endpoint: &'a str,
    reference: &'a str,
}

#[derive(Serialize)]
struct GroupValue<'a> {
    tree_id: &'a str,
}

#[derive(Serialize)]
struct BuildValue<'a> {
    note: &'a str,
}

#[derive(Serialize)]
struct NodeValue<'a> {
    group: &'a str,
}

#[derive(Serialize)]
struct TokenValue {
    source: &'static str,
}

/// A token the service made, in the one place it is ever held: the
/// reply to the call that asked for it. Only its digest is stored.
pub struct Minted {
    pub token: Zeroizing<String>,
    pub entry: TenantToken,
}

impl TryFrom<TokenRow> for TenantToken {
    type Error = ChError;

    fn try_from(row: TokenRow) -> Result<TenantToken, ChError> {
        // An operator's row names its operator, and tenants-put's
        // names nobody.
        let source = Source::parse(&row.source).filter(|source| match source {
            Source::Operator => names::is_operator(&row.put_by),
            Source::Policy => row.put_by.is_empty(),
        });
        match source {
            Some(source) if hex::is_hex_of(&row.token_sha256, 32) => Ok(TenantToken {
                token_sha256: row.token_sha256,
                source,
                put_by: row.put_by,
            }),
            _ => Err(not_ours("tenant_tokens")),
        }
    }
}

impl TryFrom<TreeRow> for Tree {
    type Error = ChError;

    fn try_from(row: TreeRow) -> Result<Tree, ChError> {
        if !names::is_tree_id(&row.tree_id)
            || !names::is_endpoint(&row.endpoint)
            || !names::is_reference(&row.reference)
        {
            return Err(not_ours("trees"));
        }
        Ok(Tree {
            tree_id: row.tree_id,
            endpoint: row.endpoint,
            reference: row.reference,
        })
    }
}

impl TryFrom<BuildRow> for Build {
    type Error = ChError;

    fn try_from(row: BuildRow) -> Result<Build, ChError> {
        if !proto::is_version_id(&row.version_id) || !proto::is_build_note(&row.note) {
            return Err(not_ours("expected_builds"));
        }
        Ok(Build {
            version_id: row.version_id,
            note: row.note,
        })
    }
}

impl TryFrom<GroupRow> for Group {
    type Error = ChError;

    fn try_from(row: GroupRow) -> Result<Group, ChError> {
        if !names::is_name(&row.name) || !names::is_tree_id(&row.tree_id) {
            return Err(not_ours("deploy_groups"));
        }
        Ok(Group {
            name: row.name,
            tree_id: row.tree_id,
        })
    }
}

/// A node's binding with the tenant that holds its key.
struct Bound {
    tenant: String,
    node: Node,
}

impl TryFrom<NodeRow> for Bound {
    type Error = ChError;

    fn try_from(row: NodeRow) -> Result<Bound, ChError> {
        if !tpm::is_name(&row.ak_name)
            || !names::is_name(&row.tenant)
            || !names::is_name(&row.deploy_group)
        {
            return Err(not_ours("node_groups"));
        }
        Ok(Bound {
            tenant: row.tenant,
            node: Node {
                ak_name: row.ak_name,
                group: row.deploy_group,
            },
        })
    }
}

#[derive(Deserialize)]
struct EnrolledRow {
    tenant: String,
    node_id: String,
    source: String,
}

/// A key's enrollment with the tenant it enrolled into.
struct Enrolled {
    tenant: String,
    enrollment: Enrollment,
}

/// What an enrollment's node_id and source may hold: text a reply can
/// carry, as the enrollment service and jobs/enroll-put write it.
fn is_label(s: &str) -> bool {
    s.len() <= ENROLLMENT_LABEL_MAX && !s.chars().any(char::is_control)
}

impl TryFrom<EnrolledRow> for Enrolled {
    type Error = ChError;

    fn try_from(row: EnrolledRow) -> Result<Enrolled, ChError> {
        if !names::is_name(&row.tenant) || !is_label(&row.node_id) || !is_label(&row.source) {
            return Err(not_ours("enrollments"));
        }
        Ok(Enrolled {
            tenant: row.tenant,
            enrollment: Enrollment {
                node_id: row.node_id,
                source: row.source,
            },
        })
    }
}

pub struct Store {
    clickhouse: ClickHouse,
    /// One change checks and writes at a time, so that two calls cannot
    /// both read "not bound elsewhere" or "not in use" and then write.
    /// This holds for one instance of the service, which is what v1
    /// runs.
    changing: Mutex<()>,
    /// The entries one answer to a list holds.
    list_max: usize,
}

impl Store {
    /// A store whose lists are cut at `list_max` entries, which the
    /// policy keeps from 1 to LIST_MAX.
    pub fn new(clickhouse: ClickHouse, list_max: usize) -> Store {
        Store {
            list_max,
            clickhouse,
            changing: Mutex::new(()),
        }
    }

    async fn select<R, T>(
        &self,
        table: &str,
        query: &str,
        params: &[(&str, &str)],
    ) -> Result<Vec<T>, ChError>
    where
        R: DeserializeOwned,
        T: TryFrom<R, Error = ChError>,
    {
        let text = self.clickhouse.post(query, params, Vec::new()).await?;
        parse_rows::<R>(table, &text)?
            .into_iter()
            .map(T::try_from)
            .collect()
    }

    /// The entries an answer holds: what the caller asks for, and at
    /// most what the policy lets an answer hold.
    fn cut(&self, limit: Option<usize>) -> usize {
        limit.map_or(self.list_max, |limit| limit.min(self.list_max))
    }

    async fn list<R, T>(
        &self,
        table: &str,
        query: &str,
        tenant: &str,
        (after, limit): (&str, Option<usize>),
    ) -> Result<Page<T>, ChError>
    where
        R: DeserializeOwned,
        T: TryFrom<R, Error = ChError>,
    {
        // One more than a reply holds, to know whether more follow.
        let cut = self.cut(limit);
        let limit = (cut + 1).to_string();
        let params = [("tenant", tenant), ("after", after), ("limit", &limit)];
        Ok(page(self.select::<R, T>(table, query, &params).await?, cut))
    }

    /// True when the query returns a row.
    async fn any(&self, query: &str, tenant: &str, name: &str) -> Result<bool, ChError> {
        let params = [("tenant", tenant), ("name", name)];
        let text = self.clickhouse.post(query, &params, Vec::new()).await?;
        Ok(text.lines().any(|line| !line.is_empty()))
    }

    /// Appends the change to shirudo.tree_changes. It goes in before
    /// the row it is about: a change that then fails leaves its line
    /// behind and is logged again when it is made again, and no row
    /// changes without a line.
    async fn log(
        &self,
        caller: &Caller,
        action: &'static str,
        subject: &str,
        value: String,
    ) -> Result<(), ChError> {
        let row = ChangeRow {
            tenant: &caller.tenant,
            operator: &caller.operator,
            action,
            subject,
            value,
        };
        self.clickhouse.insert(LOG_CHANGE, &row).await
    }

    async fn write_tree(&self, caller: &Caller, tree: &Tree, removed: bool) -> Result<(), ChError> {
        let params = [
            ("tenant", caller.tenant.as_str()),
            ("name", &tree.tree_id),
            ("endpoint", &tree.endpoint),
            ("reference", &tree.reference),
            ("removed", if removed { "1" } else { "0" }),
            ("by", &caller.operator),
        ];
        self.clickhouse
            .post(PUT_TREE, &params, Vec::new())
            .await
            .map(|_| ())
    }

    async fn write_group(
        &self,
        caller: &Caller,
        group: &Group,
        removed: bool,
    ) -> Result<(), ChError> {
        let params = [
            ("tenant", caller.tenant.as_str()),
            ("name", &group.name),
            ("tree_id", &group.tree_id),
            ("removed", if removed { "1" } else { "0" }),
            ("by", &caller.operator),
        ];
        self.clickhouse
            .post(PUT_GROUP, &params, Vec::new())
            .await
            .map(|_| ())
    }

    async fn write_build(
        &self,
        caller: &Caller,
        build: &Build,
        removed: bool,
    ) -> Result<(), ChError> {
        let params = [
            ("tenant", caller.tenant.as_str()),
            ("name", &build.version_id),
            ("note", &build.note),
            ("removed", if removed { "1" } else { "0" }),
            ("by", &caller.operator),
        ];
        self.clickhouse
            .post(PUT_BUILD, &params, Vec::new())
            .await
            .map(|_| ())
    }

    async fn write_node(&self, caller: &Caller, node: &Node, removed: bool) -> Result<(), ChError> {
        let params = [
            ("name", node.ak_name.as_str()),
            ("tenant", &caller.tenant),
            ("group", &node.group),
            ("removed", if removed { "1" } else { "0" }),
            ("by", &caller.operator),
        ];
        self.clickhouse
            .post(PUT_NODE, &params, Vec::new())
            .await
            .map(|_| ())
    }

    /// Puts the row of an operator's token: made, or retired.
    async fn write_token(
        &self,
        caller: &Caller,
        digest: &str,
        removed: bool,
    ) -> Result<(), ChError> {
        let params = [
            ("name", digest),
            ("tenant", &caller.tenant),
            ("removed", if removed { "1" } else { "0" }),
            ("source", Source::Operator.as_str()),
            ("by", &caller.operator),
        ];
        self.clickhouse
            .post(PUT_TOKEN, &params, Vec::new())
            .await
            .map(|_| ())
    }

    /// The tree the node with this key follows, if it is bound.
    /// The tree of the node a query names, when the query's token is
    /// one of the tenant the node enrolled into.
    pub async fn assignment(&self, query: &Query) -> Result<Option<Tree>, ChError> {
        let params = [
            ("name", query.ak_name.as_str()),
            ("token", query.token_sha256.as_str()),
        ];
        let rows = self
            .select::<TreeRow, Tree>("trees", ASSIGNMENT, &params)
            .await?;
        at_most_one("node_groups", rows)
    }

    pub async fn tree(&self, tenant: &str, tree_id: &str) -> Result<Option<Tree>, ChError> {
        let params = [("tenant", tenant), ("name", tree_id)];
        let rows = self
            .select::<TreeRow, Tree>("trees", GET_TREE, &params)
            .await?;
        at_most_one("trees", rows)
    }

    /// The tenant's trees after the name `after`, in the order of
    /// their names.
    pub async fn trees(
        &self,
        tenant: &str,
        after: &str,
        limit: Option<usize>,
    ) -> Result<Page<Tree>, ChError> {
        self.list::<TreeRow, Tree>("trees", LIST_TREES, tenant, (after, limit))
            .await
    }

    /// The tenant's trees after the name `after` whose endpoint starts
    /// as `under` does, in the order of their names.
    pub async fn trees_under(
        &self,
        tenant: &str,
        under: &str,
        after: &str,
        limit: Option<usize>,
    ) -> Result<Page<Tree>, ChError> {
        let cut = self.cut(limit);
        let limit = (cut + 1).to_string();
        let params = [
            ("tenant", tenant),
            ("after", after),
            ("under", under),
            ("limit", &limit),
        ];
        let rows = self.select::<TreeRow, Tree>("trees", LIST_TREES_UNDER, &params);
        Ok(page(rows.await?, cut))
    }

    /// Writes a tree in place of the one the tenant has under that
    /// name, or only where it has none when `replace` is false.
    async fn set_tree(&self, caller: &Caller, tree: &Tree, replace: bool) -> Result<bool, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        match self.tree(&caller.tenant, &tree.tree_id).await? {
            Some(held) if held == *tree => return Ok(false),
            Some(_) if !replace => return Err(Failure::Elsewhere),
            _ => {}
        }
        let value = TreeValue {
            endpoint: &tree.endpoint,
            reference: &tree.reference,
        };
        self.log(caller, "tree.put", &tree.tree_id, json_of(&value)?)
            .await?;
        self.write_tree(caller, tree, false).await?;
        Ok(true)
    }

    /// Puts a tree. False when the tenant's tree of that name already
    /// holds these values, and nothing was written.
    pub async fn put_tree(&self, caller: &Caller, tree: &Tree) -> Result<bool, Failure> {
        self.set_tree(caller, tree, true).await
    }

    /// Puts a tree where the tenant has none of that name. False when
    /// it has this very tree. A tree of that name at another endpoint
    /// or reference stays, and the call is refused.
    pub async fn add_tree(&self, caller: &Caller, tree: &Tree) -> Result<bool, Failure> {
        self.set_tree(caller, tree, false).await
    }

    /// Deletes a tree no group names and returns what it was.
    pub async fn delete_tree(&self, caller: &Caller, tree_id: &str) -> Result<Tree, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        let Some(tree) = self.tree(&caller.tenant, tree_id).await? else {
            return Err(Failure::Missing);
        };
        if self.any(TREE_USED, &caller.tenant, tree_id).await? {
            return Err(Failure::InUse);
        }
        self.log(caller, "tree.delete", tree_id, String::new())
            .await?;
        self.write_tree(caller, &tree, true).await?;
        Ok(tree)
    }

    pub async fn group(&self, tenant: &str, name: &str) -> Result<Option<Group>, ChError> {
        let params = [("tenant", tenant), ("name", name)];
        let rows = self
            .select::<GroupRow, Group>("deploy_groups", GET_GROUP, &params)
            .await?;
        at_most_one("deploy_groups", rows)
    }

    pub async fn groups(
        &self,
        tenant: &str,
        after: &str,
        limit: Option<usize>,
    ) -> Result<Page<Group>, ChError> {
        self.list::<GroupRow, Group>("deploy_groups", LIST_GROUPS, tenant, (after, limit))
            .await
    }

    /// Puts a group, whose tree the tenant must have. False when the
    /// tenant's group of that name is on that tree already.
    pub async fn put_group(&self, caller: &Caller, group: &Group) -> Result<bool, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        if self.tree(&caller.tenant, &group.tree_id).await?.is_none() {
            return Err(Failure::Missing);
        }
        if self.group(&caller.tenant, &group.name).await?.as_ref() == Some(group) {
            return Ok(false);
        }
        let value = GroupValue {
            tree_id: &group.tree_id,
        };
        self.log(caller, "group.put", &group.name, json_of(&value)?)
            .await?;
        self.write_group(caller, group, false).await?;
        Ok(true)
    }

    /// Deletes a group no node is in and returns what it was.
    pub async fn delete_group(&self, caller: &Caller, name: &str) -> Result<Group, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        let Some(group) = self.group(&caller.tenant, name).await? else {
            return Err(Failure::Missing);
        };
        if self.any(GROUP_USED, &caller.tenant, name).await? {
            return Err(Failure::InUse);
        }
        self.log(caller, "group.delete", name, String::new())
            .await?;
        self.write_group(caller, &group, true).await?;
        Ok(group)
    }

    pub async fn build(&self, tenant: &str, version_id: &str) -> Result<Option<Build>, ChError> {
        let params = [("tenant", tenant), ("name", version_id)];
        let rows = self
            .select::<BuildRow, Build>("expected_builds", GET_BUILD, &params)
            .await?;
        at_most_one("expected_builds", rows)
    }

    pub async fn builds(
        &self,
        tenant: &str,
        after: &str,
        limit: Option<usize>,
    ) -> Result<Page<Build>, ChError> {
        self.list::<BuildRow, Build>("expected_builds", LIST_BUILDS, tenant, (after, limit))
            .await
    }

    /// Allows a build to the tenant's nodes. False when the tenant
    /// has this build with this note already.
    pub async fn put_build(&self, caller: &Caller, build: &Build) -> Result<bool, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        if self
            .build(&caller.tenant, &build.version_id)
            .await?
            .as_ref()
            == Some(build)
        {
            return Ok(false);
        }
        let value = BuildValue { note: &build.note };
        self.log(caller, "build.put", &build.version_id, json_of(&value)?)
            .await?;
        self.write_build(caller, build, false).await?;
        Ok(true)
    }

    /// Deletes a build of the tenant and returns what it was.
    pub async fn delete_build(&self, caller: &Caller, version_id: &str) -> Result<Build, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        let Some(build) = self.build(&caller.tenant, version_id).await? else {
            return Err(Failure::Missing);
        };
        self.log(caller, "build.delete", version_id, String::new())
            .await?;
        self.write_build(caller, &build, true).await?;
        Ok(build)
    }

    async fn write_machine(
        &self,
        caller: &Caller,
        machine: &Machine,
        removed: bool,
    ) -> Result<(), ChError> {
        let params = [
            ("name", machine.ek_name.as_str()),
            ("tenant", &caller.tenant),
            ("node", &machine.node_id),
            ("removed", if removed { "1" } else { "0" }),
            ("by", &caller.operator),
        ];
        self.clickhouse
            .post(PUT_MACHINE, &params, Vec::new())
            .await
            .map(|_| ())
    }

    /// A machine the tenant claims. Another tenant may claim the same
    /// key: the claims of one are nothing to the other.
    pub async fn machine(&self, tenant: &str, ek_name: &str) -> Result<Option<Machine>, ChError> {
        let params = [("name", ek_name), ("tenant", tenant)];
        let rows = self
            .select::<MachineRow, Claimed>("tenant_machines", GET_MACHINE, &params)
            .await?;
        Ok(at_most_one("tenant_machines", rows)?
            .filter(|claimed| claimed.tenant == tenant)
            .map(|claimed| claimed.machine))
    }

    pub async fn machines(
        &self,
        tenant: &str,
        after: &str,
        limit: Option<usize>,
    ) -> Result<Page<Machine>, ChError> {
        let page = self
            .list::<MachineRow, Claimed>("tenant_machines", LIST_MACHINES, tenant, (after, limit))
            .await?;
        Ok(Page {
            items: page
                .items
                .into_iter()
                .map(|claimed| claimed.machine)
                .collect(),
            more: page.more,
        })
    }

    async fn machines_claimed(&self, tenant: &str) -> Result<u32, ChError> {
        let text = self
            .clickhouse
            .post(COUNT_MACHINES, &[("tenant", tenant)], Vec::new())
            .await?;
        match parse_rows::<MachinesRow>("tenant_machines", &text)?.as_slice() {
            [row] => Ok(row.machines),
            _ => Err(ChError("shirudo.tenant_machines was not counted".into())),
        }
    }

    /// Claims a machine for the caller's tenant, `max` of them at
    /// most, whatever other tenants claim on the key. False when the
    /// tenant claims the machine under this node ID already.
    pub async fn put_machine(
        &self,
        caller: &Caller,
        machine: &Machine,
        max: u32,
    ) -> Result<bool, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        match self.machine(&caller.tenant, &machine.ek_name).await? {
            Some(held) if held == *machine => return Ok(false),
            Some(_) => {}
            None if self.machines_claimed(&caller.tenant).await? >= max => {
                return Err(Failure::TooManyMachines);
            }
            None => {}
        }
        let value = MachineValue {
            node_id: &machine.node_id,
        };
        self.log(caller, "machine.put", &machine.ek_name, json_of(&value)?)
            .await?;
        self.write_machine(caller, machine, false).await?;
        Ok(true)
    }

    /// Gives up a machine of the tenant and returns what its claim was.
    pub async fn delete_machine(&self, caller: &Caller, ek_name: &str) -> Result<Machine, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        let Some(machine) = self.machine(&caller.tenant, ek_name).await? else {
            return Err(Failure::Missing);
        };
        self.log(caller, "machine.delete", ek_name, String::new())
            .await?;
        self.write_machine(caller, &machine, true).await?;
        Ok(machine)
    }

    async fn write_aws_account(
        &self,
        caller: &Caller,
        record: &AwsAccount,
        removed: bool,
    ) -> Result<(), ChError> {
        let (regions, images, tags) = (
            array_param(&record.regions),
            array_param(&record.image_ids),
            map_param(&record.require_tags),
        );
        let params = [
            ("name", record.account.as_str()),
            ("tenant", &caller.tenant),
            ("role", &record.role),
            ("removed", if removed { "1" } else { "0" }),
            ("by", &caller.operator),
        ];
        let typed = [
            ("regions", regions.as_str()),
            ("images", &images),
            ("tags", &tags),
        ];
        self.clickhouse
            .post_typed(PUT_AWS_ACCOUNT, &params, &typed, Vec::new())
            .await
            .map(|_| ())
    }

    /// An AWS account the tenant registers. Another tenant may
    /// register the same account: whose role the service can assume
    /// decides, not who registered.
    pub async fn aws_account(
        &self,
        tenant: &str,
        account: &str,
    ) -> Result<Option<AwsAccount>, ChError> {
        let params = [("name", account), ("tenant", tenant)];
        let rows = self
            .select::<AwsAccountRow, Registered>("tenant_aws_accounts", GET_AWS_ACCOUNT, &params)
            .await?;
        Ok(at_most_one("tenant_aws_accounts", rows)?
            .filter(|registered| registered.tenant == tenant)
            .map(|registered| registered.record))
    }

    pub async fn aws_accounts(
        &self,
        tenant: &str,
        after: &str,
        limit: Option<usize>,
    ) -> Result<Page<AwsAccount>, ChError> {
        let page = self
            .list::<AwsAccountRow, Registered>(
                "tenant_aws_accounts",
                LIST_AWS_ACCOUNTS,
                tenant,
                (after, limit),
            )
            .await?;
        Ok(Page {
            items: page
                .items
                .into_iter()
                .map(|registered| registered.record)
                .collect(),
            more: page.more,
        })
    }

    async fn aws_accounts_registered(&self, tenant: &str) -> Result<u32, ChError> {
        let text = self
            .clickhouse
            .post(COUNT_AWS_ACCOUNTS, &[("tenant", tenant)], Vec::new())
            .await?;
        match parse_rows::<AwsAccountsRow>("tenant_aws_accounts", &text)?.as_slice() {
            [row] => Ok(row.accounts),
            _ => Err(ChError(
                "shirudo.tenant_aws_accounts was not counted".into(),
            )),
        }
    }

    /// Registers an AWS account for the caller's tenant, `max` of them
    /// at most. False when the tenant registers it this way already.
    pub async fn put_aws_account(
        &self,
        caller: &Caller,
        record: &AwsAccount,
        max: u32,
    ) -> Result<bool, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        match self.aws_account(&caller.tenant, &record.account).await? {
            Some(held) if held == *record => return Ok(false),
            Some(_) => {}
            None if self.aws_accounts_registered(&caller.tenant).await? >= max => {
                return Err(Failure::TooManyAwsAccounts);
            }
            None => {}
        }
        let value = AwsAccountValue {
            role: &record.role,
            regions: &record.regions,
            image_ids: &record.image_ids,
            require_tags: &record.require_tags,
        };
        self.log(caller, "aws-account.put", &record.account, json_of(&value)?)
            .await?;
        self.write_aws_account(caller, record, false).await?;
        Ok(true)
    }

    /// Takes an AWS account from the tenant and returns what it was.
    pub async fn delete_aws_account(
        &self,
        caller: &Caller,
        account: &str,
    ) -> Result<AwsAccount, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        let Some(record) = self.aws_account(&caller.tenant, account).await? else {
            return Err(Failure::Missing);
        };
        self.log(caller, "aws-account.delete", account, String::new())
            .await?;
        self.write_aws_account(caller, &record, true).await?;
        Ok(record)
    }

    /// A key's binding, whichever tenant holds it.
    async fn bound(&self, ak_name: &str) -> Result<Option<Bound>, ChError> {
        let rows = self
            .select::<NodeRow, Bound>("node_groups", GET_NODE, &[("name", ak_name)])
            .await?;
        at_most_one("node_groups", rows)
    }

    /// A node's binding, when the tenant holds its key.
    pub async fn node(&self, tenant: &str, ak_name: &str) -> Result<Option<Node>, ChError> {
        Ok(self
            .bound(ak_name)
            .await?
            .filter(|bound| bound.tenant == tenant)
            .map(|bound| bound.node))
    }

    pub async fn nodes(
        &self,
        tenant: &str,
        after: &str,
        limit: Option<usize>,
    ) -> Result<Page<Node>, ChError> {
        let page = self
            .list::<NodeRow, Bound>("node_groups", LIST_NODES, tenant, (after, limit))
            .await?;
        Ok(Page {
            items: page.items.into_iter().map(|bound| bound.node).collect(),
            more: page.more,
        })
    }

    /// A key's enrollment, in whichever tenant it enrolled into.
    async fn enrolled_in(&self, ak_name: &str) -> Result<Option<Enrolled>, ChError> {
        let rows = self
            .select::<EnrolledRow, Enrolled>("enrollments", ENROLLED_IN, &[("name", ak_name)])
            .await?;
        at_most_one("enrollments", rows)
    }

    /// What the tenant has of a key: its enrollment into the tenant and
    /// the group it is in, either of which can be missing. Nothing
    /// when the tenant has neither.
    pub async fn node_state(
        &self,
        tenant: &str,
        ak_name: &str,
    ) -> Result<Option<NodeState>, ChError> {
        let group = self.node(tenant, ak_name).await?.map(|node| node.group);
        let enrollment = self
            .enrolled_in(ak_name)
            .await?
            .filter(|enrolled| enrolled.tenant == tenant)
            .map(|enrolled| enrolled.enrollment);
        if group.is_none() && enrollment.is_none() {
            return Ok(None);
        }
        Ok(Some(NodeState {
            ak_name: ak_name.into(),
            group,
            enrollment,
        }))
    }

    /// Binds a node to a group the tenant has. Only a key that enrolled
    /// into the tenant is its to bind. False when the node is in the
    /// group already.
    pub async fn put_node(&self, caller: &Caller, node: &Node) -> Result<bool, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        if self.group(&caller.tenant, &node.group).await?.is_none() {
            return Err(Failure::Missing);
        }
        let enrolled = self.enrolled_in(&node.ak_name).await?;
        if enrolled.map(|enrolled| enrolled.tenant).as_deref() != Some(caller.tenant.as_str()) {
            return Err(Failure::NotEnrolled);
        }
        if self.node(&caller.tenant, &node.ak_name).await?.as_ref() == Some(node) {
            return Ok(false);
        }
        let value = NodeValue { group: &node.group };
        self.log(caller, "node.put", &node.ak_name, json_of(&value)?)
            .await?;
        self.write_node(caller, node, false).await?;
        Ok(true)
    }

    /// Unbinds a node of the tenant and returns what its binding was.
    pub async fn delete_node(&self, caller: &Caller, ak_name: &str) -> Result<Node, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        let Some(node) = self.node(&caller.tenant, ak_name).await? else {
            return Err(Failure::Missing);
        };
        self.log(caller, "node.delete", ak_name, String::new())
            .await?;
        self.write_node(caller, &node, true).await?;
        Ok(node)
    }
}

impl Store {
    /// A token of the tenant by its digest, the policy's and its
    /// operators' alike.
    pub async fn token(&self, tenant: &str, digest: &str) -> Result<Option<TenantToken>, ChError> {
        let params = [("tenant", tenant), ("name", digest)];
        let rows = self
            .select::<TokenRow, TenantToken>("tenant_tokens", GET_TOKEN, &params)
            .await?;
        at_most_one("tenant_tokens", rows)
    }

    /// The tenant's tokens after the digest `after`, in the order of
    /// their digests.
    pub async fn tokens(
        &self,
        tenant: &str,
        after: &str,
        limit: Option<usize>,
    ) -> Result<Page<TenantToken>, ChError> {
        self.list::<TokenRow, TenantToken>("tenant_tokens", LIST_TOKENS, tenant, (after, limit))
            .await
    }

    /// How many tokens made for its operators the tenant has.
    async fn operator_tokens(&self, tenant: &str) -> Result<usize, ChError> {
        let params = [("tenant", tenant), ("source", Source::Operator.as_str())];
        let text = self
            .clickhouse
            .post(COUNT_TOKENS, &params, Vec::new())
            .await?;
        match parse_rows::<CountRow>("tenant_tokens", &text)?.as_slice() {
            [row] => Ok(row.tokens as usize),
            _ => Err(ChError("shirudo.tenant_tokens was not counted".into())),
        }
    }

    /// Makes a token for the caller's tenant and stores its digest. The
    /// token goes to the caller and nowhere else: the change log and
    /// the row hold the digest.
    pub async fn mint_token(&self, caller: &Caller) -> Result<Minted, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        if self.operator_tokens(&caller.tenant).await? >= OPERATOR_TOKENS_MAX {
            return Err(Failure::TooMany);
        }
        let token = new_tenant_token()
            .ok_or_else(|| ChError("no random bytes for a tenant token".into()))?;
        let entry = TenantToken {
            token_sha256: token_sha256(&token),
            source: Source::Operator,
            put_by: caller.operator.clone(),
        };
        let value = TokenValue {
            source: entry.source.as_str(),
        };
        let digest = entry.token_sha256.as_str();
        self.log(caller, "tenant-token.put", digest, json_of(&value)?)
            .await?;
        self.write_token(caller, digest, false).await?;
        Ok(Minted { token, entry })
    }

    /// Retires a token made for an operator of the tenant and returns
    /// what it was. A token of the policy is not the service's to
    /// retire.
    pub async fn retire_token(
        &self,
        caller: &Caller,
        digest: &str,
    ) -> Result<TenantToken, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        let Some(entry) = self.token(&caller.tenant, digest).await? else {
            return Err(Failure::Missing);
        };
        if entry.source != Source::Operator {
            return Err(Failure::InPolicy);
        }
        self.log(caller, "tenant-token.delete", digest, String::new())
            .await?;
        self.write_token(caller, digest, true).await?;
        Ok(entry)
    }
}

impl Store {
    async fn known(&self, sub: &str) -> Result<bool, ChError> {
        let text = self
            .clickhouse
            .post(GET_USER, &[("name", sub)], Vec::new())
            .await?;
        Ok(text.lines().any(|line| !line.is_empty()))
    }

    /// The tenants the account acts in, the first MEMBERSHIPS_MAX by
    /// name.
    pub async fn memberships(&self, sub: &str) -> Result<Vec<Membership>, ChError> {
        let limit = MEMBERSHIPS_MAX.to_string();
        let params = [("name", sub), ("limit", limit.as_str())];
        self.select::<MembershipRow, Membership>("tenant_members", LIST_MEMBERSHIPS, &params)
            .await
    }

    async fn tenants_made(&self) -> Result<u32, ChError> {
        let text = self.clickhouse.post(COUNT_TENANTS, &[], Vec::new()).await?;
        match parse_rows::<TenantCount>("tenants", &text)?.as_slice() {
            [row] => Ok(row.tenants),
            _ => Err(ChError("shirudo.tenants was not counted".into())),
        }
    }

    /// Makes the account's tenant with the account as its owner, then
    /// the account's row. The row comes last: a login cut short finds
    /// no account and makes the same tenant again.
    async fn sign_up(&self, who: &Identity, signup: &Signup<'_>) -> Result<(), Failure> {
        let (sub, tenant) = (who.sub.as_str(), signup.tenant);
        let text = self
            .clickhouse
            .post(GET_TENANT, &[("name", tenant)], Vec::new())
            .await?;
        match at_most_one("tenants", parse_rows::<CreatedBy>("tenants", &text)?)? {
            Some(made) if made.created_by != sub => return Err(Failure::Taken),
            Some(_) => {}
            None if self.tenants_made().await? >= signup.max_tenants => return Err(Failure::Full),
            None => {}
        }
        let caller = Caller {
            tenant: tenant.to_string(),
            operator: who.operator.clone(),
            expires: who.expires,
        };
        let value = json_of(&MemberValue { role: ROLE_OWNER })?;
        self.log(&caller, "tenant.put", sub, value).await?;
        let made = TenantRow {
            tenant,
            created_by: sub,
        };
        self.clickhouse.insert(PUT_TENANT, &made).await?;
        let owner = MemberRow {
            sub,
            tenant,
            role: ROLE_OWNER,
            put_by: &who.operator,
        };
        self.clickhouse.insert(PUT_MEMBER, &owner).await?;
        let user = UserRow {
            sub,
            connector_id: &signup.account.connector_id,
            user_id: &signup.account.user_id,
            operator: &who.operator,
        };
        Ok(self.clickhouse.insert(PUT_USER, &user).await?)
    }

    /// The tenants the account of a token acts in. An account that
    /// has not logged in before gets the tenant `signup` names first,
    /// and the answer says so.
    pub async fn login(
        &self,
        who: &Identity,
        signup: Option<&Signup<'_>>,
    ) -> Result<(Vec<Membership>, bool), Failure> {
        let mut made = false;
        if let Some(signup) = signup
            && !self.known(&who.sub).await?
        {
            let _one_at_a_time = self.changing.lock().await;
            // Two first logins of one account make one tenant.
            if !self.known(&who.sub).await? {
                self.sign_up(who, signup).await?;
                made = true;
            }
        }
        Ok((self.memberships(&who.sub).await?, made))
    }
}

#[cfg(test)]
mod tests {
    use super::super::proto::LIST_MAX;
    use super::*;

    #[test]
    fn a_row_is_held_to_its_form_again() {
        let rows: Vec<TreeRow> = parse_rows(
            "trees",
            concat!(
                r#"{"tree_id":"fleet-base","endpoint":"oci:\/\/registry.example.com\/fleet","reference":"stable"}"#,
                "\n\n",
                r#"{"tree_id":"fleet-base","endpoint":"https://registry.example.com/fleet","reference":"stable"}"#,
                "\n"
            ),
        )
        .unwrap();
        let mut trees = rows.into_iter().map(Tree::try_from);
        // ClickHouse writes a slash with a backslash before it.
        assert_eq!(
            trees.next().unwrap().unwrap().endpoint,
            "oci://registry.example.com/fleet"
        );
        let refused = trees.next().unwrap().unwrap_err();
        assert!(refused.0.contains("did not write"), "{refused}");

        assert!(parse_rows::<TreeRow>("trees", "{\n").is_err());
        assert!(parse_rows::<GroupRow>("deploy_groups", r#"{"name":"prod"}"#).is_err());
        let group = GroupRow {
            name: "Prod".into(),
            tree_id: "fleet-base".into(),
        };
        assert!(Group::try_from(group).is_err());
        let node = NodeRow {
            ak_name: "000b".into(),
            tenant: "acme".into(),
            deploy_group: "prod".into(),
        };
        assert!(Bound::try_from(node).is_err());
        let machine = |ek_name: &str, tenant: &str, node_id: &str| MachineRow {
            ek_name: ek_name.into(),
            tenant: tenant.into(),
            node_id: node_id.into(),
        };
        let ek = format!("000b{}", "5d".repeat(32));
        assert!(Claimed::try_from(machine(&ek, "acme", "rack3-node07")).is_ok());
        assert!(Claimed::try_from(machine("000b", "acme", "rack3-node07")).is_err());
        assert!(Claimed::try_from(machine(&ek, "Acme", "rack3-node07")).is_err());
        assert!(Claimed::try_from(machine(&ek, "acme", "")).is_err());
    }

    #[test]
    fn a_token_row_is_held_to_its_form_again() {
        let row = |digest: &str, source: &str, put_by: &str| TokenRow {
            token_sha256: digest.into(),
            source: source.into(),
            put_by: put_by.into(),
        };
        let digest = "4e".repeat(32);
        let made = TenantToken::try_from(row(&digest, "operator", "alice")).unwrap();
        assert_eq!(
            (made.source, made.put_by.as_str()),
            (Source::Operator, "alice")
        );
        let loaded = TenantToken::try_from(row(&digest, "policy", "")).unwrap();
        assert_eq!(loaded.source, Source::Policy);
        for (digest, source, put_by) in [
            (digest.as_str(), "operator", ""),
            (digest.as_str(), "operator", "a\nb"),
            (digest.as_str(), "policy", "alice"),
            (digest.as_str(), "Operator", "alice"),
            (digest.as_str(), "", ""),
            (&digest[..62], "operator", "alice"),
            (&digest.to_uppercase(), "policy", ""),
        ] {
            let refused = TenantToken::try_from(row(digest, source, put_by)).unwrap_err();
            assert!(refused.0.contains("did not write"), "{refused}");
        }
    }

    #[test]
    fn a_page_is_cut_at_its_cap() {
        let whole = page((0..LIST_MAX).collect::<Vec<_>>(), LIST_MAX);
        assert_eq!((whole.items.len(), whole.more), (LIST_MAX, false));
        let cut = page((0..=LIST_MAX).collect::<Vec<_>>(), LIST_MAX);
        assert_eq!((cut.items.len(), cut.more), (LIST_MAX, true));
        assert_eq!(cut.items.last(), Some(&(LIST_MAX - 1)));
        assert_eq!(page(Vec::<u8>::new(), LIST_MAX).items.len(), 0);
    }

    #[test]
    fn one_row_per_name() {
        assert_eq!(at_most_one("trees", Vec::<u8>::new()).unwrap(), None);
        assert_eq!(at_most_one("trees", vec![7]).unwrap(), Some(7));
        assert!(at_most_one("trees", vec![7, 8]).is_err());
    }

    /// Every statement names its values as parameters only.
    #[test]
    fn no_statement_takes_a_value_in_its_text() {
        for statement in [
            ASSIGNMENT,
            GET_TREE,
            LIST_TREES,
            TREE_USED,
            PUT_TREE,
            GET_GROUP,
            LIST_GROUPS,
            GROUP_USED,
            PUT_GROUP,
            ENROLLED_IN,
            GET_NODE,
            LIST_NODES,
            PUT_NODE,
            GET_MACHINE,
            LIST_MACHINES,
            COUNT_MACHINES,
            PUT_MACHINE,
            GET_AWS_ACCOUNT,
            LIST_AWS_ACCOUNTS,
            COUNT_AWS_ACCOUNTS,
            PUT_AWS_ACCOUNT,
            GET_TOKEN,
            LIST_TOKENS,
            COUNT_TOKENS,
            PUT_TOKEN,
            LOG_CHANGE,
            GET_USER,
            PUT_USER,
            GET_TENANT,
            COUNT_TENANTS,
            PUT_TENANT,
            LIST_MEMBERSHIPS,
            PUT_MEMBER,
        ] {
            assert!(!statement.contains('\''), "{statement}");
            assert!(!statement.contains("  "), "{statement}");
        }
    }
}

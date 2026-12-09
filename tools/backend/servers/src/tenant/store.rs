// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the tree service keeps of a tenant in ClickHouse: it reads and
//! inserts into shirudo.tenant_machines, shirudo.tenant_aws_accounts
//! and shirudo.tenant_tokens, makes tenants in shirudo.tenants,
//! shirudo.tenant_members and shirudo.users at a login, and inserts
//! into shirudo.tree_changes, as the tree store does.
//!
//! A row is replaced by a newer one of its name and never updated. A
//! delete puts the row again with `removed` set. Every statement is
//! fixed text, and a value goes in as a query parameter or as a
//! JSONEachRow row.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use super::names::is_node_id;
use super::proto::{
    AwsAccount, Machine, Membership, OPERATOR_TOKENS_MAX, ROLE_OWNER, Source, TenantToken,
};
use super::token::{new_tenant_token, token_sha256};
use crate::operator::is_operator;
use crate::operator::{Caller, Federated, Identity};
use crate::operator::{LIST_MEMBERSHIPS, MEMBERSHIPS_MAX};
use crate::runtime::clickhouse::{
    ChError, ClickHouse, Page, array_param, at_most_one, cut, json_of, map_param, not_ours,
    parse_rows,
};
use crate::runtime::names::is_name;
use crate::runtime::strict::unique_map;
use crate::runtime::{hex, tpm};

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

pub const PUT_MEMBER: &str = "INSERT INTO shirudo.tenant_members \
     (sub, tenant, role, put_by) FORMAT JSONEachRow";

pub const LOG_CHANGE: &str = "INSERT INTO shirudo.tree_changes \
     (tenant, operator, action, subject, value) FORMAT JSONEachRow";

/// Why a change to a tenant's records was not made.
#[derive(Debug)]
pub enum Failure {
    /// The row is not in the caller's tenant.
    Missing,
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
        if !tpm::is_ek_name(&row.ek_name) || !is_name(&row.tenant) || !is_node_id(&row.node_id) {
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
        if !is_name(&row.tenant) || record.check().is_err() {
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
        if is_name(&row.tenant) && is_name(&row.role) {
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
            Source::Operator => is_operator(&row.put_by),
            Source::Policy => row.put_by.is_empty(),
        });
        match source {
            Some(source) if hex::is_sha256(&row.token_sha256) => Ok(TenantToken {
                token_sha256: row.token_sha256,
                source,
                put_by: row.put_by,
            }),
            _ => Err(not_ours("tenant_tokens")),
        }
    }
}

/// Appends a change to shirudo.tree_changes. It goes in before the
/// row it is about: a change that then fails leaves its line behind
/// and is logged again when it is made again, and no row changes
/// without a line. The tree store writes its changes here too.
pub async fn log_change(
    clickhouse: &ClickHouse,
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
    clickhouse.insert(LOG_CHANGE, &row).await
}

pub struct Store {
    clickhouse: ClickHouse,
    /// One change checks and writes at a time, so that two calls cannot
    /// both read "not over the limit" or "no tenant of that name yet"
    /// and then write. This holds for one instance of the service,
    /// which is what v1 runs.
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

    async fn log(
        &self,
        caller: &Caller,
        action: &'static str,
        subject: &str,
        value: String,
    ) -> Result<(), ChError> {
        log_change(&self.clickhouse, caller, action, subject, value).await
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
            .clickhouse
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
            .clickhouse
            .list::<MachineRow, Claimed>(
                "tenant_machines",
                LIST_MACHINES,
                tenant,
                after,
                cut(limit, self.list_max),
            )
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
            .clickhouse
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
            .clickhouse
            .list::<AwsAccountRow, Registered>(
                "tenant_aws_accounts",
                LIST_AWS_ACCOUNTS,
                tenant,
                after,
                cut(limit, self.list_max),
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
}

impl Store {
    /// A token of the tenant by its digest, the policy's and its
    /// operators' alike.
    pub async fn token(&self, tenant: &str, digest: &str) -> Result<Option<TenantToken>, ChError> {
        let params = [("tenant", tenant), ("name", digest)];
        let rows = self
            .clickhouse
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
        self.clickhouse
            .list::<TokenRow, TenantToken>(
                "tenant_tokens",
                LIST_TOKENS,
                tenant,
                after,
                cut(limit, self.list_max),
            )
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
        self.clickhouse
            .select::<MembershipRow, Membership>("tenant_members", LIST_MEMBERSHIPS, &params)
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
    use super::*;

    #[test]
    fn a_machine_row_is_held_to_its_form_again() {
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

    /// Every statement names its values as parameters only.
    #[test]
    fn no_statement_takes_a_value_in_its_text() {
        for statement in [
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

// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the enrollment service keeps in ClickHouse: it reads
//! shirudo.enrollments for one key at a time,
//! shirudo.tenant_tokens for one digest at a time,
//! shirudo.tenant_machines for one key of one tenant and
//! shirudo.tenant_aws_accounts for one tenant, and inserts into
//! shirudo.enrollment_records, shirudo.nodes and shirudo.enrollments.
//! It needs no other grant.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::clickhouse::{ChError, ClickHouse};
use crate::tenant::names::is_node_id;
use crate::tenant::proto::AwsAccount;

const LOOKUP: &str = "SELECT ak_name, ek_name, node_id, tenant FROM shirudo.enrollments FINAL \
     WHERE ak_name = {ak:String} FORMAT JSONEachRow";

/// The tenant of a token made for an operator, which is in no policy
/// file, if the token is not retired. The source is a parameter like
/// the digest, so the statement holds no value.
pub const TOKEN_TENANT: &str = "SELECT tenant FROM shirudo.tenant_tokens FINAL \
     WHERE token_sha256 = {digest:String} AND removed = 0 AND source = {source:String} \
     FORMAT JSONEachRow";

/// The source of a row of shirudo.tenant_tokens that an operator's
/// call put, as the tree service writes it.
pub const OPERATOR_SOURCE: &str = "operator";

/// As jobs/enroll-put raises a key's trust. The node ID sorts after
/// epoch 0, where an operator's rename goes, so the rename still wins.
/// Run again, the insert changes nothing.
const INSERT_NODE: &str = "INSERT INTO shirudo.nodes (ak_name, node_id, trust) \
     SELECT ak_name, argMinStateIf(node_id, toDateTime64(0.001, 3), node_id != ''), 'enrolled' \
     FROM input('ak_name String, node_id String') GROUP BY ak_name FORMAT JSONEachRow";

const INSERT_BINDING: &str = "INSERT INTO shirudo.enrollments (ak_name, ek_name, node_id, source, tenant) FORMAT JSONEachRow";

const INSERT_RECORD: &str = "INSERT INTO shirudo.enrollment_records \
     (verdict, reason, provider, ak_name, ek_name, ek_public, ek_certificate, node_id, source, \
     tenant, subject, account, region, image_id, boot_id, nonce, credential, report, answer, answer_sha256) \
     FORMAT JSONEachRow";

/// A key's binding, the row of shirudo.enrollments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Binding {
    pub ak_name: String,
    pub ek_name: String,
    pub node_id: String,
    pub source: String,
    pub tenant: String,
}

#[derive(Deserialize)]
struct BoundRow {
    ak_name: String,
    ek_name: String,
    node_id: String,
    tenant: String,
}

#[derive(Deserialize)]
struct TenantRow {
    tenant: String,
}

/// The claim a tenant has on a machine's endorsement key. The table is
/// ordered by ek_name and tenant, so a tenant has one for a key, and
/// the claims other tenants have on the key are not read.
pub const CLAIM: &str = "SELECT tenant, node_id FROM shirudo.tenant_machines FINAL \
     WHERE ek_name = {ek:String} AND tenant = {tenant:String} AND removed = 0 \
     FORMAT JSONEachRow";

/// The AWS accounts a tenant registers, in the order of their IDs. No
/// tenant has more than the tree service's limit lets it, which is at
/// most this many.
pub const AWS_ACCOUNTS: &str = "SELECT account, role, regions, image_ids, require_tags \
     FROM shirudo.tenant_aws_accounts FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 ORDER BY account LIMIT 64 \
     FORMAT JSONEachRow";

#[derive(Deserialize)]
struct AwsAccountRow {
    account: String,
    role: String,
    regions: Vec<String>,
    image_ids: Vec<String>,
    require_tags: BTreeMap<String, String>,
}

/// A machine a tenant claims: whose it is and what the tenant calls it.
#[derive(Debug, Deserialize, PartialEq)]
pub struct Claim {
    pub tenant: String,
    pub node_id: String,
}

#[derive(Serialize)]
struct NodeRow<'a> {
    ak_name: &'a str,
    node_id: &'a str,
}

/// A row of shirudo.enrollment_records, without `at`, which the table
/// sets. The credential is wiped when the record is dropped.
#[derive(Clone, Default, Serialize)]
pub struct Record {
    /// `enrolled` or `refused`.
    pub verdict: &'static str,
    pub reason: &'static str,
    pub provider: &'static str,
    pub ak_name: String,
    pub ek_name: String,
    pub ek_public: String,
    pub ek_certificate: String,
    pub node_id: String,
    pub source: String,
    pub tenant: String,
    pub subject: String,
    pub account: String,
    pub region: String,
    pub image_id: String,
    pub boot_id: String,
    pub nonce: String,
    pub credential: Zeroizing<String>,
    pub report: String,
    pub answer: String,
    pub answer_sha256: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The key was not bound. It is now, and its record is written.
    New,
    /// The key is bound just so already. Nothing was written.
    Repeat,
    /// The key is bound otherwise.
    Rebound,
}

pub struct Bindings {
    clickhouse: ClickHouse,
    /// One enrollment decides and writes at a time, so that two answers
    /// for one key cannot both read "not bound" and bind it twice. This
    /// holds for one instance of the service, which is what v1 runs.
    binding: Mutex<()>,
}

impl Bindings {
    pub fn new(clickhouse: ClickHouse) -> Bindings {
        Bindings {
            clickhouse,
            binding: Mutex::new(()),
        }
    }

    /// The binding shirudo.enrollments holds for a key, if any.
    async fn lookup(&self, ak_name: &str) -> Result<Option<BoundRow>, ChError> {
        let text = self
            .clickhouse
            .post(LOOKUP, &[("ak", ak_name)], Vec::new())
            .await?;
        let mut rows = text.lines().filter(|line| !line.is_empty());
        let Some(line) = rows.next() else {
            return Ok(None);
        };
        // The table is ordered by ak_name, so FINAL leaves one row.
        if rows.next().is_some() {
            return Err(ChError(
                "shirudo.enrollments holds two rows for one key".into(),
            ));
        }
        let row: BoundRow = serde_json::from_str(line)
            .map_err(|e| ChError(format!("unreadable row of shirudo.enrollments: {e}")))?;
        if row.ak_name != ak_name {
            return Err(ChError(
                "shirudo.enrollments answered for another key".into(),
            ));
        }
        Ok(Some(row))
    }

    /// The tenant an operator's token names, by the token's SHA-256,
    /// if shirudo.tenant_tokens holds it and it is not retired. Asked
    /// each time and never remembered: a token an operator retires
    /// stops naming its tenant at once.
    pub async fn token_tenant(&self, digest: &str) -> Result<Option<String>, ChError> {
        let params = [("digest", digest), ("source", OPERATOR_SOURCE)];
        let text = self
            .clickhouse
            .post(TOKEN_TENANT, &params, Vec::new())
            .await?;
        let mut rows = text.lines().filter(|line| !line.is_empty());
        let Some(line) = rows.next() else {
            return Ok(None);
        };
        // The table is ordered by token_sha256, so FINAL leaves one row.
        if rows.next().is_some() {
            return Err(ChError(
                "shirudo.tenant_tokens holds two rows for one digest".into(),
            ));
        }
        let row: TenantRow = serde_json::from_str(line)
            .map_err(|e| ChError(format!("unreadable row of shirudo.tenant_tokens: {e}")))?;
        Ok(Some(row.tenant))
    }

    /// The claim shirudo.tenant_machines holds for a tenant on an
    /// endorsement key, if the tenant claims it. Asked each time and
    /// never remembered: a machine its tenant gives up enrolls into it
    /// no more from then on.
    pub async fn claim(&self, ek_name: &str, tenant: &str) -> Result<Option<Claim>, ChError> {
        let text = self
            .clickhouse
            .post(CLAIM, &[("ek", ek_name), ("tenant", tenant)], Vec::new())
            .await?;
        let mut rows = text.lines().filter(|line| !line.is_empty());
        let Some(line) = rows.next() else {
            return Ok(None);
        };
        if rows.next().is_some() {
            return Err(ChError(
                "shirudo.tenant_machines holds two rows for one key and tenant".into(),
            ));
        }
        let claim: Claim = serde_json::from_str(line)
            .map_err(|e| ChError(format!("unreadable row of shirudo.tenant_machines: {e}")))?;
        // What the tree service wrote there has this form.
        if claim.tenant != tenant || !is_node_id(&claim.node_id) {
            return Err(ChError(
                "shirudo.tenant_machines holds a row the tree service did not write".into(),
            ));
        }
        Ok(Some(claim))
    }

    /// The AWS accounts shirudo.tenant_aws_accounts holds for a tenant.
    /// Asked whenever an instance is looked for and never remembered:
    /// an account its tenant takes away is looked into no more.
    pub async fn aws_accounts(&self, tenant: &str) -> Result<Vec<AwsAccount>, ChError> {
        let text = self
            .clickhouse
            .post(AWS_ACCOUNTS, &[("tenant", tenant)], Vec::new())
            .await?;
        let mut accounts = Vec::new();
        for line in text.lines().filter(|line| !line.is_empty()) {
            let row: AwsAccountRow = serde_json::from_str(line).map_err(|e| {
                ChError(format!(
                    "unreadable row of shirudo.tenant_aws_accounts: {e}"
                ))
            })?;
            let account = AwsAccount {
                account: row.account,
                role: row.role,
                regions: row.regions,
                image_ids: row.image_ids,
                require_tags: row.require_tags,
            };
            // What the tree service wrote there has this form, and
            // FINAL leaves one row for an account and a tenant.
            let twice = accounts
                .last()
                .is_some_and(|last: &AwsAccount| last.account == account.account);
            if twice || account.check().is_err() {
                return Err(ChError(
                    "shirudo.tenant_aws_accounts holds a row the tree service did not write".into(),
                ));
            }
            accounts.push(account);
        }
        Ok(accounts)
    }

    /// Appends a row to shirudo.enrollment_records.
    pub async fn record(&self, record: &Record) -> Result<(), ChError> {
        self.clickhouse.insert(INSERT_RECORD, record).await
    }

    /// Enrolls a binding the way jobs/enroll-put does for a builder's
    /// file. `enrolled` is the record of a new binding, `rebound` the
    /// one of a key that is bound otherwise.
    ///
    /// A new binding is written as record, node, binding. The binding
    /// goes last because it is what a later run reads: until it is in,
    /// the next answer for the key is a new binding again and writes
    /// all three. So a failed insert is retried and never leaves a
    /// binding without its record. The price is that an attempt which
    /// wrote its record and then failed leaves that row behind, and
    /// the retry adds a second enrolled row for the key. Both rows
    /// verify offline, and the table is append-only, so that is
    /// accepted.
    pub async fn enroll(
        &self,
        binding: &Binding,
        enrolled: &Record,
        rebound: &Record,
    ) -> Result<Outcome, ChError> {
        let _one_at_a_time = self.binding.lock().await;
        match self.lookup(&binding.ak_name).await? {
            // A key stays in the tenant it enrolled into: enrolling it
            // into another is a rebinding.
            Some(row)
                if row.ek_name == binding.ek_name
                    && row.node_id == binding.node_id
                    && row.tenant == binding.tenant =>
            {
                Ok(Outcome::Repeat)
            }
            Some(_) => {
                // The refusal stands whether or not its record is kept.
                if let Err(e) = self.record(rebound).await {
                    tracing::warn!(ak_name = %binding.ak_name, error = %e, "cannot record a rebound refusal");
                }
                Ok(Outcome::Rebound)
            }
            None => {
                self.record(enrolled).await?;
                let node = NodeRow {
                    ak_name: &binding.ak_name,
                    node_id: &binding.node_id,
                };
                self.clickhouse.insert(INSERT_NODE, &node).await?;
                self.clickhouse.insert(INSERT_BINDING, binding).await?;
                Ok(Outcome::New)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_lookup_takes_its_values_as_parameters() {
        assert!(!TOKEN_TENANT.contains('\''), "{TOKEN_TENANT}");
        for parameter in ["{digest:String}", "{source:String}"] {
            assert!(TOKEN_TENANT.contains(parameter), "{parameter}");
        }
        // A removed row and a policy's row name no tenant here.
        assert!(TOKEN_TENANT.contains("FINAL WHERE"));
        assert!(TOKEN_TENANT.contains("removed = 0"));
    }

    #[test]
    fn a_record_is_one_row_of_the_table() {
        let record = Record {
            verdict: "refused",
            reason: "verify",
            provider: "tpm",
            report: "verdict: fail\n".into(),
            ..Record::default()
        };
        let row: serde_json::Value = serde_json::to_value(&record).unwrap();
        let columns: Vec<&str> = INSERT_RECORD
            .split(['(', ')'])
            .nth(1)
            .unwrap()
            .split(',')
            .map(str::trim)
            .collect();
        // Every column the insert names is a key of the row, and no
        // other key is there for ClickHouse to skip in silence.
        let keys: Vec<&str> = row
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let mut sorted = columns.clone();
        sorted.sort_unstable();
        assert_eq!(keys, sorted);
        assert_eq!(row["verdict"], "refused");
    }
}

// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the upatch service keeps in ClickHouse: it reads and inserts
//! into shirudo.shield_catalog and shirudo.upatch_changes. It needs no
//! other grant.
//!
//! A row is replaced by a newer one of its tenant, reference and id
//! and never updated. A delete puts the row again with `removed` set.
//! Every statement is fixed text, and a value goes in as a query
//! parameter.

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use super::names::{self, Reference};
use super::proto::{After, LIST_MAX, Selector, Upatch};
use crate::clickhouse::{ChError, ClickHouse};
use crate::hex;
use crate::tree::jwt::Caller;
use crate::tree::store::{Page, at_most_one, json_of, not_ours, parse_rows};

/// The version of a upatch the tenant put last.
pub const GET_NEWEST: &str = "SELECT reference, id, package, version, manifest_digest, fixes, \
     selector, description FROM shirudo.shield_catalog FINAL \
     WHERE tenant = {tenant:String} AND id = {id:String} AND removed = 0 \
     ORDER BY put_at DESC, reference DESC LIMIT 1 FORMAT JSONEachRow";

/// One version of a upatch. A put keeps a version of a upatch under
/// one reference, so two rows are a table written past the service.
pub const GET_VERSION: &str = "SELECT reference, id, package, version, manifest_digest, fixes, \
     selector, description FROM shirudo.shield_catalog FINAL \
     WHERE tenant = {tenant:String} AND id = {id:String} AND version = {version:String} \
     AND removed = 0 LIMIT 2 FORMAT JSONEachRow";

/// Two versions of a upatch, when it has that many.
pub const TWO_VERSIONS: &str = "SELECT reference, id, package, version, manifest_digest, fixes, \
     selector, description FROM shirudo.shield_catalog FINAL \
     WHERE tenant = {tenant:String} AND id = {id:String} AND removed = 0 \
     ORDER BY version LIMIT 2 FORMAT JSONEachRow";

pub const LIST_UPATCHES: &str = "SELECT reference, id, package, version, manifest_digest, fixes, \
     selector, description FROM shirudo.shield_catalog FINAL \
     WHERE tenant = {tenant:String} AND removed = 0 \
     AND (id, version) > ({id:String}, {version:String}) \
     ORDER BY id, version LIMIT {limit:UInt32} FORMAT JSONEachRow";

/// Each put is later than the row it replaces, whatever the clock did
/// in between, as jobs/shields-put orders its puts.
pub const PUT_UPATCH: &str = "INSERT INTO shirudo.shield_catalog \
     (tenant, reference, id, package, version, manifest_digest, fixes, selector, description, \
     removed, put_by, put_at) \
     SELECT {tenant:String}, {reference:String}, {id:String}, {package:String}, \
     {version:String}, {digest:String}, {fixes:Array(String)}, {selector:String}, \
     {description:String}, {removed:UInt8}, {by:String}, \
     greatest(now64(3), (SELECT max(put_at) FROM shirudo.shield_catalog \
     WHERE tenant = {tenant:String} AND reference = {reference:String} AND id = {id:String}) \
     + toIntervalMillisecond(1))";

/// Each row is later than the row before it of the same tenant and
/// tree, so that the order of `at` is the order the rows were written
/// in.
pub const LOG_CHANGE: &str = "INSERT INTO shirudo.upatch_changes \
     (at, tenant, operator, action, tree_id, upatch, value) \
     SELECT greatest(now64(3), (SELECT max(at) FROM shirudo.upatch_changes \
     WHERE tenant = {tenant:String} AND tree_id = {tree_id:String}) + toIntervalMillisecond(1)), \
     {tenant:String}, {by:String}, {action:String}, {tree_id:String}, {upatch:String}, \
     {value:String}";

/// Why a change was not made.
#[derive(Debug)]
pub enum Failure {
    /// The upatch, or the version named, is not in the caller's
    /// catalog.
    Missing,
    /// The catalog holds this version of the upatch under another
    /// reference.
    Elsewhere,
    /// A delete names no version and the upatch has more than one.
    Several,
    Unavailable(ChError),
}

impl From<ChError> for Failure {
    fn from(e: ChError) -> Failure {
        Failure::Unavailable(e)
    }
}

#[derive(Deserialize)]
struct UpatchRow {
    reference: String,
    id: String,
    package: String,
    version: String,
    manifest_digest: String,
    fixes: Vec<String>,
    selector: String,
    description: String,
}

/// What a put set, as shirudo.upatch_changes keeps it.
#[derive(Serialize)]
struct PutValue<'a> {
    version: &'a str,
    reference: &'a str,
    manifest_digest: &'a str,
    fixes: &'a [String],
    selector: &'a Selector,
    description: &'a str,
}

/// What a delete removed.
#[derive(Serialize)]
struct DeleteValue<'a> {
    version: &'a str,
    reference: &'a str,
}

impl TryFrom<UpatchRow> for Upatch {
    type Error = ChError;

    /// A stored value is held to its form again when it is read. A row
    /// someone wrote past the service is an error, never an answer.
    fn try_from(row: UpatchRow) -> Result<Upatch, ChError> {
        let named = Reference::parse(&row.reference)
            .is_some_and(|r| r.package == row.package && r.version == row.version);
        let sorted = row.fixes.windows(2).all(|pair| pair[0] < pair[1]);
        let selector = Selector::stored(&row.selector);
        let ok = named
            && names::is_upatch_id(&row.id)
            && hex::is_hex_of(&row.manifest_digest, 32)
            && row.fixes.len() <= names::FIXES_MAX
            && row.fixes.iter().all(|fix| names::is_advisory(fix))
            && sorted
            && names::is_description(&row.description);
        match selector {
            Some(selector) if ok => Ok(Upatch {
                id: row.id,
                package: row.package,
                version: row.version,
                reference: row.reference,
                manifest_digest: format!("sha256:{}", row.manifest_digest),
                fixes: row.fixes,
                selector,
                description: row.description,
            }),
            _ => Err(not_ours("shield_catalog")),
        }
    }
}

/// An array of advisories as ClickHouse reads an Array(String)
/// parameter. An advisory holds no quote and no backslash.
fn array_of(fixes: &[String]) -> String {
    let quoted: Vec<String> = fixes.iter().map(|fix| format!("'{fix}'")).collect();
    format!("[{}]", quoted.join(","))
}

pub struct Store {
    clickhouse: ClickHouse,
    /// One change checks and writes at a time, so that two calls cannot
    /// both read "not under another reference" and then write. This
    /// holds for one instance of the service, which is what v1 runs.
    changing: Mutex<()>,
}

impl Store {
    pub fn new(clickhouse: ClickHouse) -> Store {
        Store {
            clickhouse,
            changing: Mutex::new(()),
        }
    }

    async fn select(&self, query: &str, params: &[(&str, &str)]) -> Result<Vec<Upatch>, ChError> {
        let text = self.clickhouse.post(query, params, Vec::new()).await?;
        parse_rows::<UpatchRow>("shield_catalog", &text)?
            .into_iter()
            .map(Upatch::try_from)
            .collect()
    }

    /// Appends a row to shirudo.upatch_changes. A change to the catalog
    /// goes in before the row it is about: a change that then fails
    /// leaves its line behind and is logged again when it is made
    /// again, and no row changes without a line.
    async fn log(
        &self,
        caller: &Caller,
        action: &str,
        upatch: &str,
        value: String,
    ) -> Result<(), ChError> {
        let params = [
            ("tenant", caller.tenant.as_str()),
            ("by", &caller.operator),
            ("action", action),
            ("tree_id", ""),
            ("upatch", upatch),
            ("value", &value),
        ];
        self.clickhouse
            .post(LOG_CHANGE, &params, Vec::new())
            .await
            .map(|_| ())
    }

    async fn write(&self, caller: &Caller, upatch: &Upatch, removed: bool) -> Result<(), ChError> {
        let digest = upatch
            .manifest_digest
            .strip_prefix("sha256:")
            .unwrap_or(&upatch.manifest_digest);
        let fixes = array_of(&upatch.fixes);
        let params = [
            ("tenant", caller.tenant.as_str()),
            ("reference", &upatch.reference),
            ("id", &upatch.id),
            ("package", &upatch.package),
            ("version", &upatch.version),
            ("digest", digest),
            ("fixes", &fixes),
            ("selector", upatch.selector.as_str()),
            ("description", &upatch.description),
            ("removed", if removed { "1" } else { "0" }),
            ("by", &caller.operator),
        ];
        self.clickhouse
            .post(PUT_UPATCH, &params, Vec::new())
            .await
            .map(|_| ())
    }

    /// A version of a tenant's upatch, or the one put last when none is
    /// named.
    pub async fn upatch(
        &self,
        tenant: &str,
        id: &str,
        version: Option<&str>,
    ) -> Result<Option<Upatch>, ChError> {
        let rows = match version {
            Some(version) => {
                let params = [("tenant", tenant), ("id", id), ("version", version)];
                self.select(GET_VERSION, &params).await?
            }
            None => {
                let params = [("tenant", tenant), ("id", id)];
                self.select(GET_NEWEST, &params).await?
            }
        };
        at_most_one("shield_catalog", rows)
    }

    /// The tenant's upatches after `after`, each version an entry, in
    /// the order of the ids and then of the versions as bytes.
    pub async fn upatches(&self, tenant: &str, after: &After) -> Result<Page<Upatch>, ChError> {
        // One more than a reply holds, to know whether more follow.
        let limit = (LIST_MAX + 1).to_string();
        let params = [
            ("tenant", tenant),
            ("id", &after.id),
            ("version", &after.version),
            ("limit", &limit),
        ];
        let mut items = self.select(LIST_UPATCHES, &params).await?;
        let more = items.len() > LIST_MAX;
        items.truncate(LIST_MAX);
        Ok(Page { items, more })
    }

    /// Puts a version of a upatch. False when the catalog already holds
    /// these values, and nothing was written.
    pub async fn put_upatch(&self, caller: &Caller, upatch: &Upatch) -> Result<bool, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        let held = self
            .upatch(&caller.tenant, &upatch.id, Some(&upatch.version))
            .await?;
        match held {
            Some(held) if held == *upatch => return Ok(false),
            Some(held) if held.reference != upatch.reference => return Err(Failure::Elsewhere),
            _ => {}
        }
        let value = PutValue {
            version: &upatch.version,
            reference: &upatch.reference,
            manifest_digest: &upatch.manifest_digest,
            fixes: &upatch.fixes,
            selector: &upatch.selector,
            description: &upatch.description,
        };
        self.log(caller, "catalog.put", &upatch.id, json_of(&value)?)
            .await?;
        self.write(caller, upatch, false).await?;
        Ok(true)
    }

    /// Deletes a version of a upatch and returns what it was. Without a
    /// version, the one version the upatch has.
    pub async fn delete_upatch(
        &self,
        caller: &Caller,
        id: &str,
        version: Option<&str>,
    ) -> Result<Upatch, Failure> {
        let _one_at_a_time = self.changing.lock().await;
        let found = match version {
            Some(_) => self.upatch(&caller.tenant, id, version).await?,
            None => {
                let params = [("tenant", caller.tenant.as_str()), ("id", id)];
                let mut rows = self.select(TWO_VERSIONS, &params).await?;
                if rows.len() > 1 {
                    return Err(Failure::Several);
                }
                rows.pop()
            }
        };
        let Some(upatch) = found else {
            return Err(Failure::Missing);
        };
        let value = DeleteValue {
            version: &upatch.version,
            reference: &upatch.reference,
        };
        self.log(caller, "catalog.delete", id, json_of(&value)?)
            .await?;
        self.write(caller, &upatch, true).await?;
        Ok(upatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(line: &str) -> Result<Upatch, ChError> {
        let mut rows = parse_rows::<UpatchRow>("shield_catalog", line).unwrap();
        Upatch::try_from(rows.remove(0))
    }

    const ROW: &str = concat!(
        r#"{"reference":"oci:\/\/registry.example.com\/acme\/xfs-fix:1.0.0","id":"xfs-fix","#,
        r#""package":"xfs-fix","version":"1.0.0","#,
        r#""manifest_digest":"0000000000000000000000000000000000000000000000000000000000000001","#,
        r#""fixes":["EXAMPLE-0101","EXAMPLE-0202"],"#,
        r#""selector":"{\"labels\":{\"role\":[\"edge\"]}}","description":"xfs-fix at 1.0.0"}"#
    );

    #[test]
    fn a_row_is_held_to_its_form_again() {
        // ClickHouse writes a slash with a backslash before it.
        let upatch = row(ROW).unwrap();
        assert_eq!(
            upatch.reference,
            "oci://registry.example.com/acme/xfs-fix:1.0.0"
        );
        assert_eq!(
            upatch.manifest_digest,
            format!("sha256:{}1", "0".repeat(63))
        );
        assert_eq!(upatch.selector.as_str(), r#"{"labels":{"role":["edge"]}}"#);

        for (from, to) in [
            (r#""id":"xfs-fix""#, r#""id":".xfs""#),
            (r#""package":"xfs-fix""#, r#""package":"other""#),
            (r#""version":"1.0.0""#, r#""version":"1.0.1""#),
            (r#"oci:\/\/"#, r#"https:\/\/"#),
            (r#"00000001""#, r#"0000000A""#),
            (r#"00000001""#, r#"0000001""#),
            (
                r#"["EXAMPLE-0101","EXAMPLE-0202"]"#,
                r#"["EXAMPLE-0202","EXAMPLE-0101"]"#,
            ),
            (
                r#"["EXAMPLE-0101","EXAMPLE-0202"]"#,
                r#"["EXAMPLE-0101","EXAMPLE-0101"]"#,
            ),
            (r#"["EXAMPLE-0101","EXAMPLE-0202"]"#, r#"["A B"]"#),
            (r#"{\"labels\":{\"role\":[\"edge\"]}}"#, r#"[]"#),
            (
                r#"{\"labels\":{\"role\":[\"edge\"]}}"#,
                r#"{\"labels\": {}}"#,
            ),
            (r#""xfs-fix at 1.0.0""#, r#""two\nlines""#),
        ] {
            assert!(ROW.contains(from), "{from}");
            let refused = row(&ROW.replacen(from, to, 1)).unwrap_err();
            assert!(refused.0.contains("did not write"), "{to}: {refused}");
        }
        assert!(parse_rows::<UpatchRow>("shield_catalog", r#"{"id":"xfs-fix"}"#).is_err());
    }

    #[test]
    fn advisories_as_a_parameter() {
        assert_eq!(array_of(&[]), "[]");
        assert_eq!(
            array_of(&["CVE-2026-1".into(), "GHSA-x:1".into()]),
            "['CVE-2026-1','GHSA-x:1']"
        );
    }
}

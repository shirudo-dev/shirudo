// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the upatch service keeps in ClickHouse: it reads and inserts
//! into shirudo.shield_catalog and shirudo.upatch_changes. The records
//! of where its trees are go through the tree service's store.
//!
//! A row of the catalog is replaced by a newer one of its tenant,
//! reference and id and never updated. A delete puts the row again with
//! `removed` set. The rows of shirudo.upatch_changes about a tree are
//! what the service knows of it, read back in the order of `at`. Every
//! statement is fixed text, and a value goes in as a query parameter.

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use super::names::{self, Reference};
use super::proto::{After, Selector, TREE_UPATCHES_MAX, Upatch};
use crate::operator::Caller;
use crate::runtime::clickhouse::{
    ChError, ClickHouse, Page, at_most_one, json_of, not_ours, page, parse_rows,
};
use crate::runtime::hex;
use crate::runtime::strict;
use crate::tree::{is_endpoint, is_tree_id};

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

/// The newest row about a tree.
pub const TREE_NEWEST: &str = "SELECT action, upatch, value FROM shirudo.upatch_changes \
     WHERE tenant = {tenant:String} AND tree_id = {tree_id:String} \
     ORDER BY at DESC LIMIT 1 FORMAT JSONEachRow";

/// The newest row that says what the registry held of a tree.
pub const TREE_PUBLISHED: &str = "SELECT action, upatch, value FROM shirudo.upatch_changes \
     WHERE tenant = {tenant:String} AND tree_id = {tree_id:String} \
     AND endsWith(action, '.done') ORDER BY at DESC LIMIT 1 FORMAT JSONEachRow";

/// The row of the publication the service made a tree with.
pub const TREE_CREATED: &str = "SELECT action, upatch, value FROM shirudo.upatch_changes \
     WHERE tenant = {tenant:String} AND tree_id = {tree_id:String} \
     AND action = 'tree.create.done' ORDER BY at DESC LIMIT 1 FORMAT JSONEachRow";

/// The upatches a tree holds: those whose newest published operation is
/// an add, each with the row of that add.
pub const TREE_UPATCHES: &str = "SELECT upatch, argMax(action, at) AS last_action, \
     argMax(value, at) AS last_value FROM shirudo.upatch_changes \
     WHERE tenant = {tenant:String} AND tree_id = {tree_id:String} \
     AND action IN ('upatch.add.done', 'upatch.delete.done') \
     GROUP BY upatch HAVING last_action = 'upatch.add.done' \
     ORDER BY upatch LIMIT {limit:UInt32} FORMAT JSONEachRow";

/// The trees of the tenant the service created to merge this one, by
/// the row each was created with.
pub const MERGED_FROM: &str = "SELECT tree_id FROM (SELECT tree_id, \
     argMax(value, at) AS last_value FROM shirudo.upatch_changes \
     WHERE tenant = {tenant:String} AND action = 'tree.create.done' GROUP BY tree_id) \
     WHERE has(JSONExtract(last_value, 'merge_from', 'Array(String)'), {source:String}) \
     ORDER BY tree_id LIMIT {limit:UInt32} FORMAT JSONEachRow";

/// A tree of the tenant that holds this version of a upatch, if any.
pub const IN_A_TREE: &str = "SELECT tree_id FROM (SELECT tree_id, \
     argMax(action, at) AS last_action, argMax(value, at) AS last_value \
     FROM shirudo.upatch_changes WHERE tenant = {tenant:String} AND upatch = {id:String} \
     AND action IN ('upatch.add.done', 'upatch.delete.done') GROUP BY tree_id) \
     WHERE last_action = 'upatch.add.done' \
     AND JSONExtractString(last_value, 'version') = {version:String} \
     LIMIT 1 FORMAT JSONEachRow";

/// How many trees that merge one tree a change to it reaches.
pub const MERGED_MAX: usize = 64;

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
    /// A tree the service publishes holds the version.
    InTree,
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

/// What the registry held of a tree after a change: the publication
/// the tree's reference named.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Published {
    pub manifest_digest: String,
    pub generation: u64,
    pub head_seq: u64,
}

/// The value of a `tree.create` row, and with `published` of the row
/// that follows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Creation {
    pub endpoint: String,
    /// The trees the publication accepts nodes from, in byte order.
    pub accepts: Vec<String>,
    /// The trees of the tenant a merged tree takes its operations
    /// from, in byte order. Empty, and absent from the row, for a tree
    /// that merges none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merge_from: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<Published>,
}

/// The value of a `tree.merge` row, and with `published` of the row
/// that follows it: the publication of the merged tree the merge
/// extends. A merge that found nothing new is done with that
/// publication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Merge {
    /// The manifest digest of the publication the merge extends.
    pub parent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<Published>,
}

/// The value of a `upatch.add` or `upatch.delete` row, and with
/// `published` of the row that follows it: the package the operation
/// is made from and the publication it extends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub version: String,
    pub reference: String,
    /// The digest of the package's manifest.
    pub package_digest: String,
    /// The manifest digest of the publication the operation extends.
    pub parent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<Published>,
}

/// A change to a tree whose first row has no second: the service did
/// not see how its publish ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Open {
    Create(Creation),
    Add(String, Entry),
    Delete(String, Entry),
    Merge(Merge),
}

/// What the service knows of a tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TreeState {
    /// How the service created the tree, when it did.
    pub created: Option<Creation>,
    /// The publication the service made last.
    pub head: Option<Published>,
    pub open: Option<Open>,
    /// The newest row about the tree is a merge that failed: its
    /// sources hold operations it has no copy of.
    pub merge_failed: bool,
    /// The upatches the tree holds, in the order of their ids, each
    /// with the operation that added it. Empty for a merged tree, whose
    /// operations the service did not make.
    pub upatches: Vec<(String, Entry)>,
}

/// A tree that merges another, as MERGED_FROM names it.
#[derive(Deserialize)]
struct MergedRow {
    tree_id: String,
}

#[derive(Deserialize)]
struct StepRow {
    action: String,
    upatch: String,
    value: String,
}

/// A upatch a tree holds, with the row of the operation that added it.
#[derive(Deserialize)]
struct HeldRow {
    upatch: String,
    last_action: String,
    last_value: String,
}

impl Published {
    fn is_ours(&self) -> bool {
        names::is_digest(&self.manifest_digest) && self.head_seq < u64::MAX
    }
}

/// Whether a value says how its publish ended exactly when its row is
/// one that does, and holds a publication in its form when it does.
fn ended(done: bool, published: &Option<Published>) -> bool {
    match published {
        Some(published) => done && published.is_ours(),
        None => !done,
    }
}

impl Creation {
    fn read(value: &str, done: bool) -> Option<Creation> {
        let creation: Creation = strict::from_slice(value.as_bytes()).ok()?;
        let ok = is_endpoint(&creation.endpoint)
            && creation.accepts.len() <= names::ACCEPTS_MAX
            && creation.accepts.iter().all(|tree| is_tree_id(tree))
            && creation.merge_from.len() <= names::MERGE_MAX
            && creation
                .merge_from
                .iter()
                .all(|tree| names::is_publication_id(tree))
            && ended(done, &creation.published);
        ok.then_some(creation)
    }
}

impl Merge {
    fn read(value: &str, done: bool) -> Option<Merge> {
        let merge: Merge = strict::from_slice(value.as_bytes()).ok()?;
        let ok = names::is_digest(&merge.parent) && ended(done, &merge.published);
        ok.then_some(merge)
    }
}

impl Entry {
    fn read(value: &str, done: bool) -> Option<Entry> {
        let entry: Entry = strict::from_slice(value.as_bytes()).ok()?;
        let named = Reference::parse(&entry.reference).is_some_and(|r| r.version == entry.version);
        let ok = named
            && names::is_digest(&entry.package_digest)
            && names::is_digest(&entry.parent)
            && ended(done, &entry.published);
        ok.then_some(entry)
    }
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
            && hex::is_sha256(&row.manifest_digest)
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
    /// The upatches one answer to a list holds.
    list_max: usize,
}

impl Store {
    /// A store whose list is cut at `list_max` upatches, which the
    /// policy keeps from 1 to LIST_MAX.
    pub fn new(clickhouse: ClickHouse, list_max: usize) -> Store {
        Store {
            list_max,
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
    /// has an empty `tree_id` and goes in before the row it is about: a
    /// change that then fails leaves its line behind and is logged
    /// again when it is made again, and no row changes without a line.
    async fn log(
        &self,
        caller: &Caller,
        action: &str,
        tree_id: &str,
        upatch: &str,
        value: &str,
    ) -> Result<(), ChError> {
        let params = [
            ("tenant", caller.tenant.as_str()),
            ("by", &caller.operator),
            ("action", action),
            ("tree_id", tree_id),
            ("upatch", upatch),
            ("value", value),
        ];
        self.clickhouse
            .post(LOG_CHANGE, &params, Vec::new())
            .await
            .map(|_| ())
    }

    /// Appends a row about a tree's creation: `tree.create` before the
    /// service signs, and the same with `.done` or `.failed` once it
    /// knows what the registry holds.
    pub async fn log_creation(
        &self,
        caller: &Caller,
        action: &str,
        tree_id: &str,
        creation: &Creation,
    ) -> Result<(), ChError> {
        self.log(caller, action, tree_id, "", &json_of(creation)?)
            .await
    }

    /// Appends a row about a merge into a merged tree: `tree.merge`
    /// before the service signs, and the same with `.done` or `.failed`.
    pub async fn log_merge(
        &self,
        caller: &Caller,
        action: &str,
        tree_id: &str,
        merge: &Merge,
    ) -> Result<(), ChError> {
        self.log(caller, action, tree_id, "", &json_of(merge)?)
            .await
    }

    /// The trees of a tenant the service created to merge `source`, in
    /// the order of their names. A tenant's rows name its own trees
    /// only, so no tree of another tenant is among them.
    pub async fn merged_from(&self, tenant: &str, source: &str) -> Result<Vec<String>, ChError> {
        let limit = MERGED_MAX.to_string();
        let params = [("tenant", tenant), ("source", source), ("limit", &limit)];
        let text = self
            .clickhouse
            .post(MERGED_FROM, &params, Vec::new())
            .await?;
        parse_rows::<MergedRow>("upatch_changes", &text)?
            .into_iter()
            .map(|row| {
                names::is_publication_id(&row.tree_id)
                    .then_some(row.tree_id)
                    .ok_or_else(|| not_ours("upatch_changes"))
            })
            .collect()
    }

    /// Appends a row about a upatch in a tree: `upatch.add` or
    /// `upatch.delete`, and the same with `.done` or `.failed`.
    pub async fn log_entry(
        &self,
        caller: &Caller,
        action: &str,
        tree_id: &str,
        upatch: &str,
        entry: &Entry,
    ) -> Result<(), ChError> {
        self.log(caller, action, tree_id, upatch, &json_of(entry)?)
            .await
    }

    async fn step(
        &self,
        query: &str,
        tenant: &str,
        tree_id: &str,
    ) -> Result<Option<StepRow>, ChError> {
        let params = [("tenant", tenant), ("tree_id", tree_id)];
        let text = self.clickhouse.post(query, &params, Vec::new()).await?;
        at_most_one(
            "upatch_changes",
            parse_rows::<StepRow>("upatch_changes", &text)?,
        )
    }

    /// What the service knows of a tree, from the rows it wrote about
    /// it. A row someone wrote past the service is an error, never an
    /// answer.
    pub async fn tree_state(&self, tenant: &str, tree_id: &str) -> Result<TreeState, ChError> {
        let lost = || not_ours("upatch_changes");
        let mut state = TreeState::default();
        let Some(newest) = self.step(TREE_NEWEST, tenant, tree_id).await? else {
            return Ok(state);
        };
        state.open = match newest.action.as_str() {
            "tree.create" => Some(Open::Create(
                Creation::read(&newest.value, false).ok_or_else(lost)?,
            )),
            action @ ("upatch.add" | "upatch.delete") => {
                let entry = Entry::read(&newest.value, false).ok_or_else(lost)?;
                if !names::is_upatch_id(&newest.upatch) {
                    return Err(lost());
                }
                Some(match action {
                    "upatch.add" => Open::Add(newest.upatch, entry),
                    _ => Open::Delete(newest.upatch, entry),
                })
            }
            "tree.merge" => Some(Open::Merge(
                Merge::read(&newest.value, false).ok_or_else(lost)?,
            )),
            _ => None,
        };
        state.merge_failed = newest.action == "tree.merge.failed";
        if let Some(row) = self.step(TREE_CREATED, tenant, tree_id).await? {
            state.created = Some(Creation::read(&row.value, true).ok_or_else(lost)?);
        }
        if let Some(row) = self.step(TREE_PUBLISHED, tenant, tree_id).await? {
            let published = match row.action.as_str() {
                "tree.create.done" => Creation::read(&row.value, true).and_then(|c| c.published),
                "upatch.add.done" | "upatch.delete.done" => {
                    Entry::read(&row.value, true).and_then(|e| e.published)
                }
                "tree.merge.done" => Merge::read(&row.value, true).and_then(|m| m.published),
                _ => None,
            };
            state.head = Some(published.ok_or_else(lost)?);
        }
        let limit = (TREE_UPATCHES_MAX + 1).to_string();
        let params = [("tenant", tenant), ("tree_id", tree_id), ("limit", &limit)];
        let text = self
            .clickhouse
            .post(TREE_UPATCHES, &params, Vec::new())
            .await?;
        for row in parse_rows::<HeldRow>("upatch_changes", &text)? {
            let entry = Entry::read(&row.last_value, true).ok_or_else(lost)?;
            if row.last_action != "upatch.add.done" || !names::is_upatch_id(&row.upatch) {
                return Err(lost());
            }
            state.upatches.push((row.upatch, entry));
        }
        Ok(state)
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
    pub async fn upatches(
        &self,
        tenant: &str,
        after: &After,
        limit: Option<usize>,
    ) -> Result<Page<Upatch>, ChError> {
        // What the caller asks for, at most what the policy lets an
        // answer hold, and one more to know whether more follow.
        let cut = limit.map_or(self.list_max, |limit| limit.min(self.list_max));
        let limit = (cut + 1).to_string();
        let params = [
            ("tenant", tenant),
            ("id", &after.id),
            ("version", &after.version),
            ("limit", &limit),
        ];
        Ok(page(self.select(LIST_UPATCHES, &params).await?, cut))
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
        self.log(caller, "catalog.put", "", &upatch.id, &json_of(&value)?)
            .await?;
        self.write(caller, upatch, false).await?;
        Ok(true)
    }

    /// Deletes a version of a upatch and returns what it was. Without a
    /// version, the one version the upatch has. A version a tree holds
    /// stays: the caller sees to it that no upatch is being added to a
    /// tree meanwhile.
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
        let params = [
            ("tenant", caller.tenant.as_str()),
            ("id", id),
            ("version", &upatch.version),
        ];
        let held = self.clickhouse.post(IN_A_TREE, &params, Vec::new()).await?;
        if held.lines().any(|line| !line.is_empty()) {
            return Err(Failure::InTree);
        }
        let value = DeleteValue {
            version: &upatch.version,
            reference: &upatch.reference,
        };
        self.log(caller, "catalog.delete", "", id, &json_of(&value)?)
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

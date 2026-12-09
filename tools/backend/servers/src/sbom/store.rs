// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the SBOM service does in ClickHouse: it reads
//! shirudo.sbom_images and shirudo.sbom_vulns, which jobs/sbom-scan
//! loads, inserts the pending row of an image it stored and deletes the
//! row of an image it removed. It needs no other grant, and it keeps no
//! table of its own: the store and those two tables are the record.
//!
//! Every statement is fixed text, and a value goes in as a query
//! parameter or as a JSONEachRow row. Every statement names the tenant
//! of the caller's token, so a call reads and changes the rows of its
//! tenant alone.

use serde::{Deserialize, Serialize};

use super::names::{FindingPlace, Key};
use super::proto::{Finding, Image, State};
use crate::runtime::clickhouse::{ChError, ClickHouse, Page, at_most_one, page, parse_rows};
use crate::runtime::hex;

pub const GET_IMAGE: &str = "SELECT image_id, image_version, image_root, sbom_format, \
     sbom_sha256, toString(state) AS state, toUnixTimestamp(built_at) AS built_at, db_version, \
     toUnixTimestamp(scanned_at) AS scanned_at FROM shirudo.sbom_images FINAL \
     WHERE tenant = {tenant:String} AND image_id = {id:String} \
     AND image_version = {version:String} AND image_root = {root:String} \
     FORMAT JSONEachRow";

/// The tenant's images after one, in the order of the table's key. An
/// image id is never empty, so every image is after the empty key.
pub const LIST_IMAGES: &str = "SELECT image_id, image_version, image_root, sbom_format, \
     sbom_sha256, toString(state) AS state, toUnixTimestamp(built_at) AS built_at, db_version, \
     toUnixTimestamp(scanned_at) AS scanned_at FROM shirudo.sbom_images FINAL \
     WHERE tenant = {tenant:String} \
     AND (image_id, image_version, image_root) > ({id:String}, {version:String}, {root:String}) \
     ORDER BY image_id, image_version, image_root LIMIT {limit:UInt32} FORMAT JSONEachRow";

/// The findings of one scan of one SBOM after a pair of `vuln_id` and
/// `package`, in that order. Two rows may share the pair, a package
/// installed at two versions, so the cut is WITH TIES: a reply ends
/// with every row of its last pair, and the next goes on after the
/// pair. `rest` counts the rows after the place, those of the reply
/// included, which says whether more follow.
pub const LIST_FINDINGS: &str = "SELECT vuln_id, package, installed, fixed, severity, \
     toUInt32(count() OVER ()) AS rest FROM shirudo.sbom_vulns \
     WHERE tenant = {tenant:String} AND sbom_sha256 = {sha:String} \
     AND toUnixTimestamp(scanned_at) = {scanned:UInt32} \
     AND (vuln_id, package) > ({vuln:String}, {package:String}) \
     ORDER BY vuln_id, package LIMIT {limit:UInt32} WITH TIES FORMAT JSONEachRow";

/// The row of an image the service stored. Its scanned_at of 0 is
/// older than any scan's, and the table replaces by scanned_at.
pub const PUT_PENDING: &str = "INSERT INTO shirudo.sbom_images \
     (tenant, image_id, image_version, image_root, sbom_format, sbom_sha256, state, built_at, \
     db_version, scanned_at) FORMAT JSONEachRow";

pub const DELETE_IMAGE: &str = "DELETE FROM shirudo.sbom_images \
     WHERE tenant = {tenant:String} AND image_id = {id:String} \
     AND image_version = {version:String} AND image_root = {root:String}";

/// The format jobs/sbom-put stores, DEFAULT_FORMAT of jobs/sbom-rows.py.
pub const SBOM_FORMAT: &str = "cyclonedx-json";

#[derive(Deserialize)]
struct ImageRow {
    image_id: String,
    image_version: String,
    image_root: String,
    sbom_format: String,
    sbom_sha256: String,
    state: State,
    built_at: u64,
    db_version: String,
    scanned_at: u64,
}

#[derive(Serialize)]
struct PendingRow<'a> {
    tenant: &'a str,
    image_id: &'a str,
    image_version: &'a str,
    image_root: &'a str,
    sbom_format: &'a str,
    sbom_sha256: &'a str,
    state: State,
    built_at: u64,
    db_version: &'a str,
    scanned_at: u64,
}

#[derive(Deserialize)]
struct FindingRow {
    #[serde(flatten)]
    finding: Finding,
    rest: u64,
}

/// A row is held to the form the jobs write when it is read. A row
/// someone wrote past them is an error, never an answer.
fn not_the_jobs(table: &str) -> ChError {
    ChError(format!(
        "shirudo.{table} holds a row the jobs did not write"
    ))
}

impl TryFrom<ImageRow> for Image {
    type Error = ChError;

    fn try_from(row: ImageRow) -> Result<Image, ChError> {
        let key = Key::new(&row.image_id, &row.image_version, &row.image_root);
        let hashed = row.sbom_sha256.is_empty() || hex::is_sha256(&row.sbom_sha256);
        match key {
            Some(key) if hashed => Ok(Image {
                key,
                sbom_format: row.sbom_format,
                sbom_sha256: row.sbom_sha256,
                built_at: row.built_at,
                state: row.state,
                scanned_at: row.scanned_at,
                db_version: row.db_version,
            }),
            _ => Err(not_the_jobs("sbom_images")),
        }
    }
}

pub struct Store {
    clickhouse: ClickHouse,
    /// The images and the findings one answer to a list holds.
    images_max: usize,
    findings_max: usize,
}

impl Store {
    /// A store whose lists are cut at `images_max` images and
    /// `findings_max` findings, which the policy keeps within the
    /// bounds of proto.rs.
    pub fn new(clickhouse: ClickHouse, images_max: usize, findings_max: usize) -> Store {
        Store {
            clickhouse,
            images_max,
            findings_max,
        }
    }

    async fn images_of(&self, query: &str, params: &[(&str, &str)]) -> Result<Vec<Image>, ChError> {
        let text = self.clickhouse.post(query, params, Vec::new()).await?;
        parse_rows::<ImageRow>("sbom_images", &text)?
            .into_iter()
            .map(Image::try_from)
            .collect()
    }

    /// The tenant's row of an image, if it has one.
    pub async fn image(&self, tenant: &str, key: &Key) -> Result<Option<Image>, ChError> {
        let params = [
            ("tenant", tenant),
            ("id", key.image_id.as_str()),
            ("version", &key.image_version),
            ("root", &key.image_root),
        ];
        at_most_one("sbom_images", self.images_of(GET_IMAGE, &params).await?)
    }

    /// The tenant's images after `after`, in the order of their id,
    /// version and root.
    pub async fn images(
        &self,
        tenant: &str,
        after: &Key,
        limit: Option<usize>,
    ) -> Result<Page<Image>, ChError> {
        let cut = limit.map_or(self.images_max, |limit| limit.min(self.images_max));
        // One more than a reply holds, to know whether more follow.
        let limit = (cut + 1).to_string();
        let params = [
            ("tenant", tenant),
            ("id", after.image_id.as_str()),
            ("version", &after.image_version),
            ("root", &after.image_root),
            ("limit", &limit),
        ];
        Ok(page(self.images_of(LIST_IMAGES, &params).await?, cut))
    }

    /// The findings of the scan an image's row names, after `after`. A
    /// reply holds `limit` findings and those that share the last
    /// one's `vuln_id` and `package`.
    pub async fn findings(
        &self,
        tenant: &str,
        image: &Image,
        after: &FindingPlace,
        limit: Option<usize>,
    ) -> Result<Page<Finding>, ChError> {
        let cut = limit.map_or(self.findings_max, |limit| limit.min(self.findings_max));
        let (scanned, limit) = (image.scanned_at.to_string(), cut.to_string());
        let params = [
            ("tenant", tenant),
            ("sha", image.sbom_sha256.as_str()),
            ("scanned", &scanned),
            ("vuln", &after.vuln_id),
            ("package", &after.package),
            ("limit", &limit),
        ];
        let text = self
            .clickhouse
            .post(LIST_FINDINGS, &params, Vec::new())
            .await?;
        let rows = parse_rows::<FindingRow>("sbom_vulns", &text)?;
        let more = rows.first().is_some_and(|row| row.rest > rows.len() as u64);
        let mut items: Vec<Finding> = rows.into_iter().map(|row| row.finding).collect();
        // The rows of one pair come in no order of their own.
        items.sort();
        Ok(Page { items, more })
    }

    /// Writes the pending row of an image the service stored, for a
    /// tenant that has no row of it. A scan that loads its own row in
    /// between loses nothing: the pending row is the older one.
    pub async fn put_pending(&self, tenant: &str, image: &Image) -> Result<(), ChError> {
        let row = PendingRow {
            tenant,
            image_id: &image.key.image_id,
            image_version: &image.key.image_version,
            image_root: &image.key.image_root,
            sbom_format: &image.sbom_format,
            sbom_sha256: &image.sbom_sha256,
            state: image.state,
            built_at: image.built_at,
            db_version: &image.db_version,
            scanned_at: image.scanned_at,
        };
        self.clickhouse.insert(PUT_PENDING, &row).await
    }

    /// Removes the tenant's row of an image. Its findings stay until
    /// the TTL of shirudo.sbom_vulns takes them.
    pub async fn delete_image(&self, tenant: &str, key: &Key) -> Result<(), ChError> {
        let params = [
            ("tenant", tenant),
            ("id", key.image_id.as_str()),
            ("version", &key.image_version),
            ("root", &key.image_root),
        ];
        self.clickhouse
            .post(DELETE_IMAGE, &params, Vec::new())
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_statement_names_the_tenant() {
        for statement in [GET_IMAGE, LIST_IMAGES, LIST_FINDINGS, DELETE_IMAGE] {
            assert!(
                statement.contains("tenant = {tenant:String}"),
                "{statement}"
            );
            // A value is a parameter, never text.
            assert!(!statement.contains('\''), "{statement}");
        }
        for statement in [GET_IMAGE, LIST_IMAGES] {
            assert!(statement.contains("sbom_images FINAL"), "{statement}");
        }
        assert!(PUT_PENDING.contains("tenant, image_id"));
    }

    fn row(change: impl Fn(&mut serde_json::Value)) -> Result<Image, ChError> {
        let mut row = serde_json::json!({
            "image_id": "fleet-os", "image_version": "2026.11.1", "image_root": "",
            "sbom_format": "cyclonedx-json", "sbom_sha256": "5b".repeat(32), "state": "ok",
            "built_at": 1_793_606_400u64, "db_version": "2026-11-02T00:00:00Z",
            "scanned_at": 1_800_000_000u64,
        });
        change(&mut row);
        let line = format!("{row}\n");
        let mut rows = parse_rows::<ImageRow>("sbom_images", &line)?;
        Image::try_from(rows.remove(0))
    }

    #[test]
    fn a_row_is_held_to_its_form_when_read() {
        let image = row(|_| {}).unwrap();
        assert_eq!(image.key.place(), "fleet-os/2026.11.1/-");
        assert_eq!((image.state, image.scanned_at), (State::Ok, 1_800_000_000));
        // A scan's row of an image it refused has no hash.
        let refused = row(|r| {
            r["state"] = "parse_error".into();
            r["sbom_sha256"] = "".into();
        });
        assert_eq!(refused.unwrap().state, State::ParseError);
        for (name, value) in [
            ("image_id", "../x"),
            ("image_id", ""),
            ("image_version", ".hidden"),
            ("image_root", "-"),
            ("image_root", "abc"),
            ("sbom_sha256", "abc"),
            ("state", "scanning"),
        ] {
            let read = row(|r| r[name] = value.into());
            assert!(read.is_err(), "{name} {value}");
        }
    }

    #[test]
    fn a_finding_row_carries_what_follows() {
        let line = r#"{"vuln_id":"CVE-1","package":"github.com\/x","installed":"1","fixed":"","severity":"HIGH","rest":3}"#;
        let rows = parse_rows::<FindingRow>("sbom_vulns", line).unwrap();
        assert_eq!(rows[0].rest, 3);
        assert_eq!(rows[0].finding.package, "github.com/x");
    }
}

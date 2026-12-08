// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The messages of the upatch service: the records operators put and
//! read, the trees they have the service publish and the upatches they
//! have it add to a tree and delete from one. Every parser refuses
//! what it does not know: an unknown key, a key given twice, a value in
//! another form.

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::value::RawValue;
use serde_json::{Map, Number, Value};

use super::names::{self, Reference};
use crate::tree::names::is_tree_id;
use crate::tree::strict;

pub const UPATCH_SCHEMA: &str = "shirudo.upatch.record/1";
pub const UPATCHES_SCHEMA: &str = "shirudo.upatch.records/1";
pub const PUBLICATION_SCHEMA: &str = "shirudo.upatch.publication/1";
pub const PUBLICATIONS_SCHEMA: &str = "shirudo.upatch.publications/1";
pub const APPEND_SCHEMA: &str = "shirudo.upatch.append/1";
pub const CHANGE_SCHEMA: &str = "shirudo.upatch.change/1";
pub const CERTIFICATE_SCHEMA: &str = "shirudo.upatch.certificate/1";

/// The certificate a tenant's trees are signed under.
#[derive(Serialize)]
pub struct CertificateDoc {
    pub schema: &'static str,
    /// The certificate in DER, in base64.
    pub cert_der: String,
    /// The SHA-256 of that DER, in lowercase hex.
    pub cert_sha256: String,
}

/// The body of an operator's put. A record with 16 advisories, a
/// selector and a description of the longest each may be is under
/// 8 KiB without white space.
pub const RECORD_MAX: usize = 16 * 1024;
/// The entries of one list reply. The rest follows `next`.
pub const LIST_MAX: usize = 64;
/// The body of a put of a publication or of a upatch in one. A
/// publication that accepts 16 trees is under 2.5 KiB.
pub const REQUEST_MAX: usize = 4096;
/// The upatches one tree holds through the service. A reply names them
/// all.
pub const TREE_UPATCHES_MAX: usize = 256;

/// A JSON value none of whose objects gives a key twice. serde_json's
/// own value would keep the last one in silence.
struct Unique;

impl<'de> DeserializeSeed<'de> for Unique {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Unique {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("a number JSON does not have"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(value) = seq.next_element_seed(Unique)? {
            out.push(value);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(Unique)?;
            if out.insert(key.clone(), value).is_some() {
                return Err(serde::de::Error::custom(format!(
                    "the key {key:?} is given twice"
                )));
            }
        }
        Ok(Value::Object(out))
    }
}

/// A upatch's selector as the catalog keeps it: a JSON object, written
/// without white space and with the keys of every object in byte
/// order. It is copied from a put and never evaluated: what selects
/// the nodes of a tree is the selector the package holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selector(String);

impl Selector {
    /// The selector that leaves no node out.
    pub fn any() -> Selector {
        Selector("{}".into())
    }

    fn of(value: Value) -> Result<Selector, String> {
        if !value.is_object() {
            return Err("selector is not an object".into());
        }
        let text = value.to_string();
        if text.len() > names::SELECTOR_MAX {
            return Err(format!(
                "selector is larger than {} bytes",
                names::SELECTOR_MAX
            ));
        }
        Ok(Selector(text))
    }

    /// Holds stored text to the form a put wrote it in.
    pub fn stored(text: &str) -> Option<Selector> {
        let mut de = serde_json::Deserializer::from_str(text);
        let value = Unique.deserialize(&mut de).ok()?;
        de.end().ok()?;
        Selector::of(value)
            .ok()
            .filter(|selector| selector.0 == text)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for Selector {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Selector, D::Error> {
        Selector::of(Unique.deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl Serialize for Selector {
    /// The object itself, not its text in a string.
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match serde_json::from_str::<&RawValue>(&self.0) {
            Ok(raw) => raw.serialize(s),
            Err(e) => Err(serde::ser::Error::custom(e)),
        }
    }
}

/// One version of a upatch and where it is published. The values are
/// checked ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upatch {
    /// The id of the package's `[upatches.tree]` entry.
    pub id: String,
    pub package: String,
    pub version: String,
    /// `oci://<registry>/<repository>:<version>`.
    pub reference: String,
    /// The package's manifest: `sha256:` and 64 lowercase hex digits.
    pub manifest_digest: String,
    /// The advisories the upatch fixes, in byte order.
    pub fixes: Vec<String>,
    pub selector: Selector,
    pub description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpatch {
    schema: String,
    #[serde(default, deserialize_with = "strict::present")]
    id: Option<String>,
    #[serde(default, deserialize_with = "strict::present")]
    package: Option<String>,
    #[serde(default, deserialize_with = "strict::present")]
    version: Option<String>,
    reference: String,
    manifest_digest: String,
    #[serde(default, deserialize_with = "strict::present")]
    fixes: Option<Vec<String>>,
    #[serde(default, deserialize_with = "strict::present")]
    selector: Option<Selector>,
    #[serde(default, deserialize_with = "strict::present")]
    description: Option<String>,
}

/// A body may repeat what the path or the reference names, as a reply
/// does, but not name another.
fn same(what: &str, of: &str, held: &str, body: Option<String>) -> Result<(), String> {
    match body {
        Some(value) if value != held => Err(format!("{what} is not the one of the {of}")),
        _ => Ok(()),
    }
}

/// The advisories of a put, each once, in byte order.
pub fn fixes_of(mut fixes: Vec<String>) -> Result<Vec<String>, String> {
    if fixes.len() > names::FIXES_MAX {
        return Err(format!(
            "fixes names more than {} advisories",
            names::FIXES_MAX
        ));
    }
    if !fixes.iter().all(|fix| names::is_advisory(fix)) {
        return Err(
            "fixes holds what is not 1 to 255 bytes of letters, digits, ., _, : and -".into(),
        );
    }
    fixes.sort_unstable();
    if fixes.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("fixes names an advisory twice".into());
    }
    Ok(fixes)
}

/// Parses the body of `PUT /v1/upatches/<id>`. The reference names the
/// package and its version, so a body that names them too must name
/// the same.
pub fn parse_upatch(id: &str, body: &[u8]) -> Result<Upatch, String> {
    if body.len() > RECORD_MAX {
        return Err("larger than a record".into());
    }
    let raw: RawUpatch = strict::from_slice(body).map_err(|e| e.to_string())?;
    if raw.schema != UPATCH_SCHEMA {
        return Err("not a shirudo.upatch.record/1".into());
    }
    if !names::is_upatch_id(id) {
        return Err("the id is not a upatch name".into());
    }
    same("id", "path", id, raw.id)?;
    let Some(reference) = Reference::parse(&raw.reference) else {
        return Err("reference is not oci://<registry>/<repository>:<version>".into());
    };
    same("package", "reference", reference.package, raw.package)?;
    same("version", "reference", reference.version, raw.version)?;
    if !names::is_digest(&raw.manifest_digest) {
        return Err("manifest_digest is not sha256:<64 lowercase hex>".into());
    }
    let description = raw.description.unwrap_or_default();
    if !names::is_description(&description) {
        return Err("description is not at most 1024 bytes without a control character".into());
    }
    Ok(Upatch {
        id: id.to_string(),
        package: reference.package.to_string(),
        version: reference.version.to_string(),
        fixes: fixes_of(raw.fixes.unwrap_or_default())?,
        selector: raw.selector.unwrap_or_else(Selector::any),
        description,
        manifest_digest: raw.manifest_digest,
        reference: raw.reference,
    })
}

/// A upatch as a reply names it. In a list it has no schema of its
/// own. The members are written in this order, the one the format page
/// gives.
#[derive(Serialize)]
pub struct UpatchDoc<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<&'static str>,
    pub id: &'a str,
    pub package: &'a str,
    pub version: &'a str,
    pub reference: &'a str,
    pub manifest_digest: &'a str,
    pub fixes: &'a [String],
    pub selector: &'a Selector,
    pub description: &'a str,
}

impl Upatch {
    pub fn doc(&self, schema: Option<&'static str>) -> UpatchDoc<'_> {
        UpatchDoc {
            schema,
            id: &self.id,
            package: &self.package,
            version: &self.version,
            reference: &self.reference,
            manifest_digest: &self.manifest_digest,
            fixes: &self.fixes,
            selector: &self.selector,
            description: &self.description,
        }
    }
}

/// A list reply. `next` is what to ask for the rest after, and is there
/// only when the list was cut at LIST_MAX entries.
#[derive(Serialize)]
pub struct UpatchesDoc<'a> {
    pub schema: &'static str,
    pub upatches: Vec<UpatchDoc<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// Where a list goes on: after this version of this upatch. A list
/// is in the order of the ids and, within a upatch, of its versions as
/// bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct After {
    pub id: String,
    pub version: String,
}

impl After {
    /// Reads `<id>/<version>`, as a list reply's `next` gives it.
    pub fn parse(s: &str) -> Option<After> {
        let (id, version) = s.split_once('/')?;
        (names::is_upatch_id(id) && names::is_version(version)).then(|| After {
            id: id.to_string(),
            version: version.to_string(),
        })
    }
}

impl Upatch {
    /// What a list cut at this upatch goes on after.
    pub fn after(&self) -> String {
        format!("{}/{}", self.id, self.version)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPublication {
    schema: String,
    #[serde(default, deserialize_with = "strict::present")]
    tree_id: Option<String>,
    #[serde(default, deserialize_with = "strict::present")]
    accepts: Option<Vec<String>>,
    #[serde(default, deserialize_with = "strict::present")]
    merge_from: Option<Vec<String>>,
}

/// What `PUT /v1/publications/<tree-id>` asks for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Asked {
    /// The trees the publication accepts nodes from, each once, in
    /// byte order.
    pub accepts: Vec<String>,
    /// The trees the publication takes its operations from, each once,
    /// in byte order, which is the order it copies them in. Empty for
    /// a tree that merges none.
    pub merge_from: Vec<String>,
}

/// Holds a list of tree names to its form: each once, none the tree
/// itself, sorted.
fn tree_names(
    what: &str,
    tree_id: &str,
    mut trees: Vec<String>,
    max: usize,
    named: fn(&str) -> bool,
) -> Result<Vec<String>, String> {
    if trees.len() > max {
        return Err(format!("{what} names more than {max} trees"));
    }
    if !trees.iter().all(|tree| named(tree)) {
        return Err(format!("{what} holds what is not a tree's name"));
    }
    trees.sort_unstable();
    if trees.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(format!("{what} names a tree twice"));
    }
    if trees.iter().any(|tree| tree == tree_id) {
        return Err(format!("{what} names the tree itself"));
    }
    Ok(trees)
}

/// Parses the body of `PUT /v1/publications/<tree-id>`. A source of a
/// merged tree is a tree the service publishes, so it has the name of
/// one; a tree nodes are accepted from may have any tree ID.
pub fn parse_publication(tree_id: &str, body: &[u8]) -> Result<Asked, String> {
    if body.len() > REQUEST_MAX {
        return Err("larger than a request".into());
    }
    let raw: RawPublication = strict::from_slice(body).map_err(|e| e.to_string())?;
    if raw.schema != PUBLICATION_SCHEMA {
        return Err("not a shirudo.upatch.publication/1".into());
    }
    if !names::is_publication_id(tree_id) {
        return Err("the tree_id is not the name of a publication".into());
    }
    same("tree_id", "path", tree_id, raw.tree_id)?;
    if raw.merge_from.as_ref().is_some_and(Vec::is_empty) {
        return Err("merge_from names no tree".into());
    }
    Ok(Asked {
        accepts: tree_names(
            "accepts",
            tree_id,
            raw.accepts.unwrap_or_default(),
            names::ACCEPTS_MAX,
            is_tree_id,
        )?,
        merge_from: tree_names(
            "merge_from",
            tree_id,
            raw.merge_from.unwrap_or_default(),
            names::MERGE_MAX,
            names::is_publication_id,
        )?,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAppend {
    schema: String,
    #[serde(default, deserialize_with = "strict::present")]
    version: Option<String>,
}

/// Parses the body of `PUT /v1/publications/<tree-id>/upatches/<id>` and
/// returns the version it names, if any.
pub fn parse_append(body: &[u8]) -> Result<Option<String>, String> {
    if body.len() > REQUEST_MAX {
        return Err("larger than a request".into());
    }
    let raw: RawAppend = strict::from_slice(body).map_err(|e| e.to_string())?;
    if raw.schema != APPEND_SCHEMA {
        return Err("not a shirudo.upatch.append/1".into());
    }
    if raw
        .version
        .as_deref()
        .is_some_and(|v| !names::is_version(v))
    {
        return Err("version is not a package version".into());
    }
    Ok(raw.version)
}

/// A upatch a tree holds, as a publication's reply names it.
#[derive(Serialize)]
pub struct HeldDoc<'a> {
    pub id: &'a str,
    pub version: &'a str,
    pub reference: &'a str,
    /// The sequence number of the operation that added it.
    pub seq: u64,
}

/// A tree the service publishes. In a list it has no schema of its own
/// and names only where the tree is. The reply to a call about one
/// tree also says what the service published last and which upatches the
/// tree holds, when the service published the tree. A merged tree
/// names its sources, holds no upatches of its own, and says so when
/// the merge the service ran last for it failed.
#[derive(Serialize)]
pub struct PublicationDoc<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<&'static str>,
    pub tree_id: &'a str,
    pub endpoint: &'a str,
    pub reference: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepts: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merge_from: Option<&'a [String]>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub merge_failed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upatches: Option<Vec<HeldDoc<'a>>>,
}

#[derive(Serialize)]
pub struct PublicationsDoc<'a> {
    pub schema: &'static str,
    pub publications: Vec<PublicationDoc<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<&'a str>,
}

/// The reply to a put or a delete of a upatch in a tree: the operation
/// that added or deleted it and the publication that holds it.
#[derive(Serialize)]
pub struct ChangeDoc<'a> {
    pub schema: &'static str,
    pub tree_id: &'a str,
    pub upatch: &'a str,
    pub version: &'a str,
    /// `add` or `delete`.
    pub op: &'static str,
    pub seq: u64,
    pub generation: u64,
    pub manifest_digest: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const REFERENCE: &str = "oci://registry.example.com/acme/xfs-fix:1.0.0";

    fn digest() -> String {
        format!("sha256:{}", "ab".repeat(32))
    }

    fn body() -> Value {
        json!({
            "schema": UPATCH_SCHEMA,
            "reference": REFERENCE,
            "manifest_digest": digest(),
            "fixes": ["EXAMPLE-0202", "EXAMPLE-0101"],
            "selector": {"labels": {"role": ["edge"]}, "architecture": ["x86_64"]},
            "description": "Bounds the extent count",
        })
    }

    fn parse(body: &Value) -> Result<Upatch, String> {
        parse_upatch("xfs-fix", body.to_string().as_bytes())
    }

    fn with(key: &str, value: Value) -> Value {
        let mut body = body();
        body[key] = value;
        body
    }

    #[test]
    fn a_record_parses() {
        let upatch = parse(&body()).unwrap();
        assert_eq!(upatch.id, "xfs-fix");
        assert_eq!(
            (upatch.package.as_str(), upatch.version.as_str()),
            ("xfs-fix", "1.0.0")
        );
        assert_eq!(upatch.reference, REFERENCE);
        assert_eq!(upatch.manifest_digest, digest());
        assert_eq!(upatch.fixes, ["EXAMPLE-0101", "EXAMPLE-0202"]);
        assert_eq!(
            upatch.selector.as_str(),
            r#"{"architecture":["x86_64"],"labels":{"role":["edge"]}}"#
        );
        assert_eq!(upatch.description, "Bounds the extent count");

        // A body may repeat what the path and the reference name.
        let mut full = body();
        full["id"] = json!("xfs-fix");
        full["package"] = json!("xfs-fix");
        full["version"] = json!("1.0.0");
        assert_eq!(parse(&full).unwrap(), upatch);

        // The id is the entry's and need not be the package's.
        let other = parse_upatch("xfs-extents", body().to_string().as_bytes()).unwrap();
        assert_eq!(
            (other.id.as_str(), other.package.as_str()),
            ("xfs-extents", "xfs-fix")
        );
    }

    #[test]
    fn what_a_record_may_leave_out() {
        let least = json!({"schema": UPATCH_SCHEMA, "reference": REFERENCE,
                           "manifest_digest": digest()});
        let upatch = parse(&least).unwrap();
        assert!(upatch.fixes.is_empty());
        assert_eq!(upatch.selector, Selector::any());
        assert_eq!(upatch.description, "");
        for gone in ["schema", "reference", "manifest_digest"] {
            let mut body = least.clone();
            body.as_object_mut().unwrap().remove(gone);
            assert!(parse(&body).unwrap_err().contains(gone), "{gone}");
        }
    }

    #[test]
    fn a_record_that_is_refused() {
        for (key, value) in [
            ("schema", json!("shirudo.upatch.record/2")),
            ("schema", json!("shirudo.tree.record/1")),
            ("id", json!("other")),
            ("id", json!(null)),
            ("package", json!("other")),
            ("package", json!(null)),
            ("version", json!("1.0.1")),
            (
                "reference",
                json!("registry.example.com/acme/xfs-fix:1.0.0"),
            ),
            (
                "reference",
                json!("oci://registry.example.com/acme/xfs-fix"),
            ),
            ("reference", json!(null)),
            ("manifest_digest", json!("ab".repeat(32))),
            (
                "manifest_digest",
                json!(format!("sha256:{}", "AB".repeat(32))),
            ),
            ("fixes", json!("EXAMPLE-0101")),
            ("fixes", json!(["A B"])),
            ("fixes", json!(["A", "A"])),
            ("fixes", json!([1])),
            ("fixes", json!(null)),
            (
                "fixes",
                json!((0..17).map(|n| format!("A-{n}")).collect::<Vec<_>>()),
            ),
            ("selector", json!([])),
            ("selector", json!("{}")),
            ("selector", json!(null)),
            ("selector", json!({"labels": {"role": ["r".repeat(1024)]}})),
            ("description", json!("two\nlines")),
            ("description", json!("d".repeat(1025))),
            ("description", json!(7)),
            ("description", json!(null)),
            ("extra", json!(1)),
        ] {
            assert!(parse(&with(key, value.clone())).is_err(), "{key}: {value}");
        }
        // The bounds themselves pass.
        for (key, value) in [
            (
                "fixes",
                json!((0..16).map(|n| format!("A-{n}")).collect::<Vec<_>>()),
            ),
            ("description", json!("d".repeat(1024))),
        ] {
            assert!(parse(&with(key, value.clone())).is_ok(), "{key}: {value}");
        }
        for id in ["", ".xfs", "xfs fix", "a/b"] {
            assert!(
                parse_upatch(id, body().to_string().as_bytes()).is_err(),
                "{id}"
            );
        }
        // A key twice, at the top and inside the selector; the members
        // without their names; bytes after the object; over the cap.
        let text = body().to_string();
        for bad in [
            text.replacen(r#""description":"#, r#""reference":"x","reference":"#, 1),
            text.replacen(r#""labels":{"#, r#""labels":{"role":[],"#, 1),
            format!(r#"["{UPATCH_SCHEMA}","{REFERENCE}","{}"]"#, digest()),
            format!("{text} x"),
            format!("{text}{}", " ".repeat(RECORD_MAX)),
        ] {
            assert!(parse_upatch("xfs-fix", bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_selector_is_kept_in_one_form() {
        let spaced = r#"{"schema": "shirudo.upatch.record/1", "reference": "oci://r/p:1",
            "manifest_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "selector": { "b" : [ 1, 2.5, true, null ], "a" : { "y" : "é", "x" : "/" } } }"#;
        let upatch = parse_upatch("p", spaced.as_bytes()).unwrap();
        let text = r#"{"a":{"x":"/","y":"é"},"b":[1,2.5,true,null]}"#;
        assert_eq!(upatch.selector.as_str(), text);
        assert_eq!(Selector::stored(text), Some(upatch.selector.clone()));
        // A reply holds the object, not its text.
        let reply = serde_json::to_string(&upatch.doc(Some(UPATCH_SCHEMA))).unwrap();
        assert!(reply.contains(&format!(r#""selector":{text},"#)), "{reply}");

        for other in [
            r#"{"b":[1,2.5,true,null],"a":{"x":"/","y":"é"}}"#,
            r#"{"a": {}}"#,
            r#"{"a":1,"a":1}"#,
            r#"{"a":1} "#,
            "[]",
            "{",
            "",
        ] {
            assert_eq!(Selector::stored(other), None, "{other}");
        }
        assert_eq!(Selector::stored("{}"), Some(Selector::any()));
    }

    #[test]
    fn a_record_is_written_in_the_order_of_the_format() {
        let upatch = parse(&body()).unwrap();
        assert_eq!(
            serde_json::to_string(&upatch.doc(Some(UPATCH_SCHEMA))).unwrap(),
            format!(
                concat!(
                    r#"{{"schema":"shirudo.upatch.record/1","id":"xfs-fix","package":"xfs-fix","#,
                    r#""version":"1.0.0","reference":"{}","manifest_digest":"{}","#,
                    r#""fixes":["EXAMPLE-0101","EXAMPLE-0202"],"#,
                    r#""selector":{{"architecture":["x86_64"],"labels":{{"role":["edge"]}}}},"#,
                    r#""description":"Bounds the extent count"}}"#
                ),
                REFERENCE,
                digest()
            )
        );
        let list = UpatchesDoc {
            schema: UPATCHES_SCHEMA,
            upatches: vec![upatch.doc(None)],
            next: Some(upatch.after()),
        };
        let text = serde_json::to_string(&list).unwrap();
        assert!(
            text.starts_with(
                r#"{"schema":"shirudo.upatch.records/1","upatches":[{"id":"xfs-fix","#
            )
        );
        assert!(text.ends_with(r#""next":"xfs-fix/1.0.0"}"#), "{text}");
    }

    #[test]
    fn where_a_list_goes_on() {
        assert_eq!(
            After::parse("xfs-fix/1.0.0+b"),
            Some(After {
                id: "xfs-fix".into(),
                version: "1.0.0+b".into()
            })
        );
        for bad in ["", "xfs-fix", "xfs-fix/", "/1.0.0", "a/b/c", ".a/1", "a/.1"] {
            assert_eq!(After::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_publication_parses() {
        let parse = |body: Value| parse_publication("qa-observe", body.to_string().as_bytes());
        let parse = |body: Value| parse(body).map(|asked| asked.accepts);
        assert_eq!(parse(json!({"schema": PUBLICATION_SCHEMA})), Ok(Vec::new()));
        assert_eq!(
            parse(
                json!({"schema": PUBLICATION_SCHEMA, "tree_id": "qa-observe",
                         "accepts": ["qa-base", "Fleet_1"]})
            ),
            Ok(vec!["Fleet_1".to_string(), "qa-base".to_string()])
        );
        let sixteen: Vec<String> = (0..16).map(|n| format!("tree-{n:02}")).collect();
        assert_eq!(
            parse(json!({"schema": PUBLICATION_SCHEMA, "accepts": sixteen})),
            Ok(sixteen.clone())
        );
        let mut seventeen = sixteen;
        seventeen.push("tree-16".into());
        for bad in [
            json!({}),
            json!({"schema": "shirudo.tree.record/1"}),
            json!({"schema": PUBLICATION_SCHEMA, "tree_id": "qa-enforce"}),
            json!({"schema": PUBLICATION_SCHEMA, "tree_id": null}),
            json!({"schema": PUBLICATION_SCHEMA, "accepts": null}),
            json!({"schema": PUBLICATION_SCHEMA, "accepts": "qa-base"}),
            json!({"schema": PUBLICATION_SCHEMA, "accepts": ["qa base"]}),
            json!({"schema": PUBLICATION_SCHEMA, "accepts": ["qa-base", "qa-base"]}),
            json!({"schema": PUBLICATION_SCHEMA, "accepts": ["qa-observe"]}),
            json!({"schema": PUBLICATION_SCHEMA, "accepts": seventeen}),
            json!({"schema": PUBLICATION_SCHEMA, "endpoint": "oci://r/t"}),
            json!([PUBLICATION_SCHEMA]),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
        let body = json!({"schema": PUBLICATION_SCHEMA}).to_string();
        for id in ["", "Qa", "qa--observe", "qa-", "a/b", &"t".repeat(64)] {
            assert!(parse_publication(id, body.as_bytes()).is_err(), "{id}");
        }
        let padded = format!("{body}{}", " ".repeat(REQUEST_MAX));
        assert!(parse_publication("qa-observe", padded.as_bytes()).is_err());
    }

    #[test]
    fn a_merged_publication_parses() {
        let parse = |body: Value| parse_publication("qa-all", body.to_string().as_bytes());
        assert_eq!(
            parse(json!({"schema": PUBLICATION_SCHEMA, "accepts": ["Fleet_1"],
                         "merge_from": ["qa-net", "qa-base"]})),
            Ok(Asked {
                accepts: vec!["Fleet_1".to_string()],
                merge_from: vec!["qa-base".to_string(), "qa-net".to_string()],
            })
        );
        let sixteen: Vec<String> = (0..16).map(|n| format!("tree-{n:02}")).collect();
        let asked = parse(json!({"schema": PUBLICATION_SCHEMA, "merge_from": sixteen}));
        assert_eq!(asked.unwrap().merge_from, sixteen);
        let mut seventeen = sixteen;
        seventeen.push("tree-16".into());
        for bad in [
            json!({"schema": PUBLICATION_SCHEMA, "merge_from": null}),
            json!({"schema": PUBLICATION_SCHEMA, "merge_from": []}),
            json!({"schema": PUBLICATION_SCHEMA, "merge_from": "qa-base"}),
            // A tree ID, but not the name of a tree the service publishes.
            json!({"schema": PUBLICATION_SCHEMA, "merge_from": ["Fleet_1"]}),
            json!({"schema": PUBLICATION_SCHEMA, "merge_from": ["qa-base", "qa-base"]}),
            json!({"schema": PUBLICATION_SCHEMA, "merge_from": ["qa-all"]}),
            json!({"schema": PUBLICATION_SCHEMA, "merge_from": ["oci://r/qa-base"]}),
            json!({"schema": PUBLICATION_SCHEMA, "merge_from": seventeen}),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_append_parses() {
        let parse = |body: Value| parse_append(body.to_string().as_bytes());
        assert_eq!(parse(json!({"schema": APPEND_SCHEMA})), Ok(None));
        assert_eq!(
            parse(json!({"schema": APPEND_SCHEMA, "version": "1.0.0"})),
            Ok(Some("1.0.0".to_string()))
        );
        for bad in [
            json!({}),
            json!({"schema": UPATCH_SCHEMA}),
            json!({"schema": APPEND_SCHEMA, "version": null}),
            json!({"schema": APPEND_SCHEMA, "version": "1.0 0"}),
            json!({"schema": APPEND_SCHEMA, "version": 1}),
            json!({"schema": APPEND_SCHEMA, "op": "delete"}),
            json!([APPEND_SCHEMA, "1.0.0"]),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_publication_is_written_in_the_order_of_the_format() {
        let accepts = vec!["qa-base".to_string()];
        let digest = digest();
        let doc = PublicationDoc {
            schema: Some(PUBLICATION_SCHEMA),
            tree_id: "qa-observe",
            endpoint: "oci://registry.example.com/acme/trees/qa-observe",
            reference: "stable",
            accepts: Some(&accepts),
            merge_from: None,
            merge_failed: false,
            generation: Some(2),
            head_seq: Some(1),
            manifest_digest: Some(&digest),
            upatches: Some(vec![HeldDoc {
                id: "xfs-fix",
                version: "1.0.0",
                reference: REFERENCE,
                seq: 1,
            }]),
        };
        assert_eq!(
            serde_json::to_string(&doc).unwrap(),
            format!(
                concat!(
                    r#"{{"schema":"shirudo.upatch.publication/1","tree_id":"qa-observe","#,
                    r#""endpoint":"oci://registry.example.com/acme/trees/qa-observe","#,
                    r#""reference":"stable","accepts":["qa-base"],"generation":2,"head_seq":1,"#,
                    r#""manifest_digest":"{}","upatches":[{{"id":"xfs-fix","version":"1.0.0","#,
                    r#""reference":"{}","seq":1}}]}}"#
                ),
                digest, REFERENCE
            )
        );
        // In a list, and for a tree the service did not publish, only
        // where the tree is.
        let listed = PublicationDoc {
            schema: None,
            accepts: None,
            generation: None,
            head_seq: None,
            manifest_digest: None,
            upatches: None,
            ..doc
        };
        assert_eq!(
            serde_json::to_string(&listed).unwrap(),
            concat!(
                r#"{"tree_id":"qa-observe","#,
                r#""endpoint":"oci://registry.example.com/acme/trees/qa-observe","#,
                r#""reference":"stable"}"#
            )
        );
        // A merged tree names its sources, and a merge that failed.
        let sources = vec!["qa-base".to_string(), "qa-net".to_string()];
        let merged = PublicationDoc {
            merge_from: Some(&sources),
            merge_failed: true,
            upatches: None,
            ..doc
        };
        let merged = serde_json::to_string(&merged).unwrap();
        assert!(
            merged.contains(
                r#""accepts":["qa-base"],"merge_from":["qa-base","qa-net"],"merge_failed":true,"generation":2"#
            ),
            "{merged}"
        );
        let change = ChangeDoc {
            schema: CHANGE_SCHEMA,
            tree_id: "qa-observe",
            upatch: "xfs-fix",
            version: "1.0.0",
            op: "add",
            seq: 1,
            generation: 2,
            manifest_digest: &digest,
        };
        assert_eq!(
            serde_json::to_string(&change).unwrap(),
            format!(
                concat!(
                    r#"{{"schema":"shirudo.upatch.change/1","tree_id":"qa-observe","#,
                    r#""upatch":"xfs-fix","version":"1.0.0","op":"add","seq":1,"generation":2,"#,
                    r#""manifest_digest":"{}"}}"#
                ),
                digest
            )
        );
    }
}

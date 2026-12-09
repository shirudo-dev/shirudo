// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The four commands the upatch service publishes with: bpm tree
//! create for a tree's first generation, bpm tree append for one upatch
//! added or deleted, bpm tree merge for what the sources of a merged
//! tree published since, and bpm tree show to read back what a tree's
//! reference holds. The service signs nothing and fetches nothing
//! itself: shirudo does, as an operator's own run of it would.
//!
//! Every value a command line gets is one the service checked, and an
//! option's value goes in the option's own argument, after `=`, so that
//! no value is read as an option.

use std::path::Path;

use serde::Deserialize;
use tracing::warn;

use super::names;
use crate::runtime::command::{Output, RunError, Shirudo, Slot};
use crate::tree::is_tree_id;

/// bpm tree create and bpm tree append print one line: the reference
/// and a digest.
const LINE_MAX: u64 = 1024;
/// What bpm tree show may print: a publication of the 64 operations a
/// segment holds before bpm tree append seals it is some hundred KiB
/// with long selectors.
pub const SHOW_MAX: u64 = 4 * 1024 * 1024;
/// bpm tree merge prints a line per generation it publishes, and a run
/// publishes more than one only past the 512 operations of a segment.
const MERGE_LINES_MAX: u64 = 64 * LINE_MAX;
/// What `shirudo genkey` may print.
const GENKEY_OUTPUT_MAX: u64 = 4096;

/// How a publish ended, as far as its command says.
#[derive(Debug, PartialEq, Eq)]
pub enum Ran {
    /// The command succeeded and printed the manifest digest of what
    /// the reference now holds.
    Published(String),
    /// The command failed, or the service does not know: it may have
    /// written the reference before it ended.
    Unsure,
}

/// How a merge ended, as far as its command says.
#[derive(Debug, PartialEq, Eq)]
pub enum Merged {
    /// The command succeeded and printed the manifest digest of what
    /// the reference now holds.
    Published(String),
    /// The command succeeded and printed nothing: the sources hold
    /// nothing the tree has no copy of.
    Nothing,
    /// The command failed, or the service does not know.
    Unsure,
}

/// What a tree's reference holds, as bpm tree show verified it under
/// the tenant's certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub manifest_digest: String,
    pub tree_id: String,
    pub generation: u64,
    /// The publication this one replaced, None for a first one.
    pub parent: Option<String>,
    /// In byte order.
    pub accepts: Vec<String>,
    /// The sources of a merged tree, in byte order. Empty for a tree
    /// that merges none.
    pub merge_from: Vec<String>,
    pub base_seq: u64,
    pub head_seq: u64,
    /// The newest operation of the document: its `seq`, `op` and `id`.
    pub last: Option<(u64, String, String)>,
}

#[derive(Deserialize)]
struct RawShown {
    manifest_digest: String,
    document: RawDocument,
}

/// The members of a publication document the service reads. A document
/// is as its operator signed it and may hold others.
#[derive(Deserialize)]
struct RawDocument {
    tree_id: String,
    generation: u64,
    #[serde(default)]
    parent_manifest_digest: Option<String>,
    #[serde(default)]
    accepts: Vec<String>,
    #[serde(default)]
    merge: Option<RawMerge>,
    base: RawSeq,
    operations: Vec<RawOperation>,
    head: RawSeq,
}

#[derive(Deserialize)]
struct RawMerge {
    sources: Vec<RawSource>,
}

#[derive(Deserialize)]
struct RawSource {
    tree_id: String,
}

#[derive(Deserialize)]
struct RawSeq {
    seq: u64,
}

#[derive(Deserialize)]
struct RawOperation {
    seq: u64,
    op: String,
    id: String,
}

/// Reads what bpm tree show printed: one JSON object. The command
/// verified the publication, and the service still holds every value
/// it goes on to use to its form.
pub fn parse_show(stdout: &[u8]) -> Result<Shown, String> {
    let raw: RawShown = serde_json::from_slice(stdout).map_err(|e| e.to_string())?;
    let document = raw.document;
    if !names::is_digest(&raw.manifest_digest) {
        return Err("manifest_digest is not sha256:<64 lowercase hex>".into());
    }
    if !is_tree_id(&document.tree_id) {
        return Err("tree_id is not a tree ID".into());
    }
    let parent = document.parent_manifest_digest;
    if parent.as_deref().is_some_and(|p| !names::is_digest(p)) {
        return Err("parent_manifest_digest is not sha256:<64 lowercase hex>".into());
    }
    let mut accepts = document.accepts;
    if accepts.len() > names::ACCEPTS_MAX || !accepts.iter().all(|tree| is_tree_id(tree)) {
        return Err("accepts is not at most 16 tree IDs".into());
    }
    accepts.sort_unstable();
    let sources = document.merge.map_or_else(Vec::new, |merge| merge.sources);
    let mut merge_from: Vec<String> = sources.into_iter().map(|s| s.tree_id).collect();
    if merge_from.len() > names::MERGE_MAX || !merge_from.iter().all(|tree| is_tree_id(tree)) {
        return Err("merge.sources is not at most 16 tree IDs".into());
    }
    merge_from.sort_unstable();
    let (base_seq, head_seq) = (document.base.seq, document.head.seq);
    let count = document.operations.len() as u64;
    if base_seq.checked_add(count) != Some(head_seq) {
        return Err("head.seq is not base.seq and the operations".into());
    }
    let last = match document.operations.into_iter().next_back() {
        Some(last) => {
            let known = matches!(last.op.as_str(), "add" | "delete");
            if last.seq != head_seq || !known || !names::is_upatch_id(&last.id) {
                return Err("the last operation is not the head's".into());
            }
            Some((last.seq, last.op, last.id))
        }
        None => None,
    };
    Ok(Shown {
        manifest_digest: raw.manifest_digest,
        tree_id: document.tree_id,
        generation: document.generation,
        parent,
        accepts,
        merge_from,
        base_seq,
        head_seq,
        last,
    })
}

/// The digest in the line bpm tree create and bpm tree append print:
/// `<endpoint>:<reference> sha256:<hex>`.
pub fn parse_published(stdout: &[u8], endpoint: &str) -> Option<String> {
    let line = std::str::from_utf8(stdout).ok()?.strip_suffix('\n')?;
    let (place, digest) = line.split_once(' ')?;
    let named = place.strip_prefix(endpoint)?.strip_prefix(':')?;
    (named == names::TREE_REFERENCE && names::is_digest(digest)).then(|| digest.to_string())
}

/// What bpm tree merge printed: nothing, or such a line for each
/// generation it published, of which the last names what the reference
/// holds. None for anything else.
pub fn parse_merged(stdout: &[u8], endpoint: &str) -> Option<Merged> {
    if stdout.is_empty() {
        return Some(Merged::Nothing);
    }
    let text = std::str::from_utf8(stdout).ok()?.strip_suffix('\n')?;
    let mut last = None;
    for line in text.split('\n') {
        last = Some(parse_published(format!("{line}\n").as_bytes(), endpoint)?);
    }
    last.map(Merged::Published)
}

/// One tree a command is about, and the key it is signed with.
pub struct Target<'a> {
    pub tenant: &'a str,
    pub tree_id: &'a str,
    pub endpoint: &'a str,
    pub keys_dir: &'a str,
}

/// One upatch added to a tree or deleted from it.
pub struct Operation<'a> {
    /// False for a delete.
    pub add: bool,
    pub upatch: &'a str,
    /// The package the operation is made from.
    pub reference: &'a str,
    pub package_digest: &'a str,
    /// The manifest digest the tree's reference has to hold.
    pub parent: &'a str,
}

pub struct Publisher {
    shirudo: Shirudo,
}

impl Publisher {
    pub fn new(shirudo: Shirudo) -> Publisher {
        Publisher { shirudo }
    }

    /// A slot of the runner when one is free.
    pub fn try_slot(&self) -> Option<Slot<'_>> {
        self.shirudo.try_slot()
    }

    /// How many commands the runner started.
    pub fn runs(&self) -> u64 {
        self.shirudo.runs()
    }

    /// Runs `shirudo genkey`, which writes a signing key and its
    /// certificate into `keys_dir`, or says why it could not run it to
    /// its end.
    pub async fn genkey(&self, slot: &mut Slot<'_>, keys_dir: &str) -> Result<Output, String> {
        let args = ["genkey".to_string(), format!("--keys-dir={keys_dir}")];
        let scratch = self.shirudo.scratch().await.map_err(|e| e.to_string())?;
        slot.run(scratch.path(), &args, GENKEY_OUTPUT_MAX)
            .await
            .map_err(|_| "shirudo genkey did not run to its end".to_string())
    }

    async fn run(
        &self,
        slot: &mut Slot<'_>,
        target: &Target<'_>,
        what: &'static str,
        args: &[String],
        stdout_max: u64,
    ) -> Option<Output> {
        let (tenant, tree_id) = (target.tenant, target.tree_id);
        let dir = match self.shirudo.scratch().await {
            Ok(dir) => dir,
            Err(e) => {
                warn!(tenant, tree_id, command = what, error = %e, "cannot make a scratch directory");
                return None;
            }
        };
        match slot.run(dir.path(), args, stdout_max).await {
            Ok(output) => {
                if output.status != Some(0) {
                    // What the command said is the only account of why.
                    warn!(
                        tenant,
                        tree_id,
                        command = what,
                        status = ?output.status,
                        said = output.stderr,
                        "the command failed"
                    );
                }
                Some(output)
            }
            Err(RunError::Timeout) => {
                warn!(tenant, tree_id, command = what, "the command timed out");
                None
            }
            Err(RunError::Io(e)) => {
                warn!(tenant, tree_id, command = what, error = %e, "cannot run the command");
                None
            }
        }
    }

    async fn publish(
        &self,
        slot: &mut Slot<'_>,
        target: &Target<'_>,
        what: &'static str,
        args: &[String],
    ) -> Ran {
        let digest = match self.run(slot, target, what, args, LINE_MAX).await {
            Some(output) if output.status == Some(0) => {
                parse_published(&output.stdout, target.endpoint)
            }
            _ => return Ran::Unsure,
        };
        match digest {
            Some(digest) => Ran::Published(digest),
            None => {
                let (tenant, tree_id) = (target.tenant, target.tree_id);
                warn!(
                    tenant,
                    tree_id,
                    command = what,
                    "the command printed no digest"
                );
                Ran::Unsure
            }
        }
    }

    /// Publishes a first generation without operations. bpm tree create
    /// writes nothing where the reference holds a publication. With
    /// sources, each the endpoint and the ID of a tree, the tree is a
    /// merged tree: the command reads each source under the key the
    /// tree is signed with, and refuses one that key did not sign.
    pub async fn create(
        &self,
        slot: &mut Slot<'_>,
        target: &Target<'_>,
        accepts: &[String],
        sources: &[(String, String)],
    ) -> Ran {
        let mut args = vec![
            "bpm".to_string(),
            "tree".into(),
            "create".into(),
            target.endpoint.into(),
            format!("--tree-id={}", target.tree_id),
            format!("--keys-dir={}", target.keys_dir),
        ];
        args.extend(accepts.iter().map(|tree| format!("--accept-from={tree}")));
        let named = |(endpoint, tree): &(String, String)| format!("--merge-from={endpoint}#{tree}");
        args.extend(sources.iter().map(named));
        self.publish(slot, target, "bpm tree create", &args).await
    }

    /// Copies into a merged tree what its sources published since its
    /// last generation. bpm tree merge reads the sources from the
    /// tree's own signed publication and writes nothing unless the
    /// reference holds `parent`.
    pub async fn merge(&self, slot: &mut Slot<'_>, target: &Target<'_>, parent: &str) -> Merged {
        let args = [
            "bpm".to_string(),
            "tree".into(),
            "merge".into(),
            target.endpoint.into(),
            format!("--tree-id={}", target.tree_id),
            format!("--parent-digest={parent}"),
            format!("--keys-dir={}", target.keys_dir),
        ];
        let what = "bpm tree merge";
        let merged = match self.run(slot, target, what, &args, MERGE_LINES_MAX).await {
            Some(output) if output.status == Some(0) => {
                parse_merged(&output.stdout, target.endpoint)
            }
            _ => return Merged::Unsure,
        };
        merged.unwrap_or_else(|| {
            let (tenant, tree_id) = (target.tenant, target.tree_id);
            warn!(
                tenant,
                tree_id,
                command = what,
                "the command printed no digest"
            );
            Merged::Unsure
        })
    }

    /// Publishes the next generation with one operation. bpm tree
    /// append writes nothing unless the reference holds `parent`.
    pub async fn append(
        &self,
        slot: &mut Slot<'_>,
        target: &Target<'_>,
        op: &Operation<'_>,
    ) -> Ran {
        let mut args = vec![
            "bpm".to_string(),
            "tree".into(),
            "append".into(),
            op.reference.into(),
            format!("--package-digest={}", op.package_digest),
            target.endpoint.into(),
            format!("--tree-id={}", target.tree_id),
            format!("--entry={}", op.upatch),
            format!("--parent-digest={}", op.parent),
            format!("--keys-dir={}", target.keys_dir),
        ];
        if !op.add {
            args.push("--op=delete".into());
        }
        self.publish(slot, target, "bpm tree append", &args).await
    }

    /// What the tree's reference holds. None when the registry holds no
    /// publication there, holds one the tenant's key did not sign, or
    /// cannot be asked: the command tells those apart in words only.
    pub async fn show(&self, slot: &mut Slot<'_>, target: &Target<'_>) -> Option<Shown> {
        let cert = Path::new(target.keys_dir).join("cert.der");
        let args = [
            "bpm".to_string(),
            "tree".into(),
            "show".into(),
            target.endpoint.into(),
            format!("--cert={}", cert.display()),
        ];
        let output = self
            .run(slot, target, "bpm tree show", &args, SHOW_MAX)
            .await
            .filter(|output| output.status == Some(0))?;
        match parse_show(&output.stdout) {
            Ok(shown) => Some(shown),
            Err(why) => {
                let (tenant, tree_id) = (target.tenant, target.tree_id);
                warn!(tenant, tree_id, why, "bpm tree show printed no publication");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn digest(seed: u8) -> String {
        format!("sha256:{}", format!("{seed:02x}").repeat(32))
    }

    fn shown() -> Value {
        json!({
            "manifest_digest": digest(2),
            "document": {
                "schema": 1, "tree_id": "qa-observe", "generation": 3,
                "parent_manifest_digest": digest(1),
                "accepts": ["qa-base", "Fleet_1"],
                "base": {"seq": 0},
                "operations": [
                    {"seq": 1, "op": "add", "id": "ssl-fix", "selector": {},
                     "artifact": {"repository": "oci://r/acme/trees/qa-observe"},
                     "operation_digest": digest(8)},
                    {"seq": 2, "op": "delete", "id": "ssl-fix", "fixes": ["A"],
                     "operation_digest": digest(9)}],
                "head": {"seq": 2},
            },
        })
    }

    fn parse(value: &Value) -> Result<Shown, String> {
        parse_show(format!("{value}\n").as_bytes())
    }

    #[test]
    fn what_bpm_tree_show_printed() {
        assert_eq!(
            parse(&shown()),
            Ok(Shown {
                manifest_digest: digest(2),
                tree_id: "qa-observe".into(),
                generation: 3,
                parent: Some(digest(1)),
                accepts: vec!["Fleet_1".into(), "qa-base".into()],
                merge_from: Vec::new(),
                base_seq: 0,
                head_seq: 2,
                last: Some((2, "delete".into(), "ssl-fix".into())),
            })
        );
        // A first generation: no parent, no accepts, no operation.
        let first = json!({
            "manifest_digest": digest(1),
            "document": {"schema": 1, "tree_id": "qa-observe", "generation": 1,
                         "base": {"seq": 0}, "operations": [], "head": {"seq": 0}},
        });
        let first = parse(&first).unwrap();
        assert_eq!((first.parent, first.last, first.head_seq), (None, None, 0));
        assert!(first.accepts.is_empty());
        // A merged tree names its sources.
        let mut merged = shown();
        merged["document"]["merge"] = json!({"sources": [
            {"tree_id": "qa-net", "endpoint": "oci://r/acme/trees/qa-net", "seq": 0},
            {"tree_id": "qa-base", "endpoint": "oci://r/acme/trees/qa-base", "seq": 2,
             "history_root": "00", "manifest_digest": digest(4)}]});
        assert_eq!(
            parse(&merged).unwrap().merge_from,
            vec!["qa-base".to_string(), "qa-net".to_string()]
        );
        // A segment after a sealed one starts above 0.
        let mut later = shown();
        later["document"]["base"] = json!({"seq": 64, "segment_manifest_digest": digest(3),
                                           "history_root": "00"});
        later["document"]["operations"][0]["seq"] = json!(65);
        later["document"]["operations"][1]["seq"] = json!(66);
        later["document"]["head"]["seq"] = json!(66);
        assert_eq!(parse(&later).unwrap().base_seq, 64);
    }

    #[test]
    fn output_that_is_no_publication() {
        let with = |path: &[&str], value: Value| {
            let mut doc = shown();
            let mut at = &mut doc;
            for key in &path[..path.len() - 1] {
                at = &mut at[*key];
            }
            at[path[path.len() - 1]] = value;
            doc
        };
        for bad in [
            with(&["manifest_digest"], json!("00".repeat(32))),
            with(&["manifest_digest"], json!(null)),
            with(&["document", "tree_id"], json!("qa observe")),
            with(&["document", "tree_id"], json!(7)),
            with(&["document", "generation"], json!(-1)),
            with(&["document", "generation"], json!("3")),
            with(&["document", "parent_manifest_digest"], json!("sha256:00")),
            with(&["document", "accepts"], json!(["a b"])),
            with(&["document", "accepts"], json!("qa-base")),
            with(
                &["document", "accepts"],
                json!((0..17).map(|n| format!("t{n}")).collect::<Vec<_>>()),
            ),
            with(&["document", "merge"], json!({})),
            with(
                &["document", "merge"],
                json!({"sources": [{"tree_id": "a b"}]}),
            ),
            with(&["document", "merge"], json!({"sources": ["qa-base"]})),
            with(
                &["document", "merge"],
                json!({"sources": (0..17).map(|n| json!({"tree_id": format!("t{n}")}))
                                         .collect::<Vec<_>>()}),
            ),
            with(&["document", "base"], json!({})),
            with(&["document", "head", "seq"], json!(3)),
            with(&["document", "base", "seq"], json!(1)),
            with(&["document", "operations"], json!([])),
            with(&["document", "operations"], json!({})),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
        let mut last = shown();
        last["document"]["operations"][1]["seq"] = json!(7);
        assert!(parse(&last).is_err());
        last["document"]["operations"][1] = json!({"seq": 2, "op": "replace", "id": "ssl-fix"});
        assert!(parse(&last).is_err());
        last["document"]["operations"][1] = json!({"seq": 2, "op": "add", "id": ".ssl"});
        assert!(parse(&last).is_err());
        for bad in ["", "{", "[]", "null", "{}", r#"{"manifest_digest": "x"}"#] {
            assert!(parse_show(bad.as_bytes()).is_err(), "{bad}");
        }
        // Two objects are not one.
        let twice = format!("{}\n{}\n", shown(), shown());
        assert!(parse_show(twice.as_bytes()).is_err());
    }

    #[test]
    fn the_line_a_publish_prints() {
        let endpoint = "oci://registry.example.com/acme/trees/qa-observe";
        let line = |text: &str| parse_published(text.as_bytes(), endpoint);
        assert_eq!(
            line(&format!("{endpoint}:stable {}\n", digest(1))),
            Some(digest(1))
        );
        for bad in [
            String::new(),
            format!("{endpoint}:stable {}", digest(1)),
            format!("{endpoint}:stable {}\n\n", digest(1)),
            format!("{endpoint}:stable  {}\n", digest(1)),
            format!("{endpoint}:canary {}\n", digest(1)),
            format!("{endpoint}-2:stable {}\n", digest(1)),
            format!("oci://other/acme/trees/qa-observe:stable {}\n", digest(1)),
            format!("{endpoint}:stable sha256:00\n"),
            format!("{endpoint}:stable {} x\n", digest(1)),
            format!("warning\n{endpoint}:stable {}\n", digest(1)),
        ] {
            assert_eq!(line(&bad), None, "{bad:?}");
        }
        assert_eq!(parse_published(b"\xff\xfe\n", endpoint), None);
    }

    #[test]
    fn what_a_merge_prints() {
        let endpoint = "oci://registry.example.com/acme/trees/qa-all";
        let merged = |text: &str| parse_merged(text.as_bytes(), endpoint);
        assert_eq!(merged(""), Some(Merged::Nothing));
        assert_eq!(
            merged(&format!("{endpoint}:stable {}\n", digest(1))),
            Some(Merged::Published(digest(1)))
        );
        // A run past a full segment: the last generation is the one
        // the reference holds.
        assert_eq!(
            merged(&format!(
                "{endpoint}:stable {}\n{endpoint}:stable {}\n",
                digest(1),
                digest(2)
            )),
            Some(Merged::Published(digest(2)))
        );
        for bad in [
            "\n".to_string(),
            format!("{endpoint}:stable {}", digest(1)),
            format!("{endpoint}:stable {}\n\n", digest(1)),
            format!("warning\n{endpoint}:stable {}\n", digest(1)),
            format!("{endpoint}:stable {}\nmore\n", digest(1)),
            format!("oci://other/qa-all:stable {}\n", digest(1)),
        ] {
            assert_eq!(merged(&bad), None, "{bad:?}");
        }
    }
}

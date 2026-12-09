// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! upatch-server-store -- make one change or one lookup the way the
//! upatch service does once it has checked a call, for
//! tools/backend/test/upatch-server.sh, which runs it against a real
//! ClickHouse. It is a test program and is not installed.
//!
//!   upatch-server-store <tenant> <operator> put <id> <record.json>
//!   upatch-server-store <tenant> <operator> delete <id> [<version>]
//!   upatch-server-store <tenant> <operator> get <id> [<version>]
//!   upatch-server-store <tenant> <operator> list [<id>/<version>]
//!   upatch-server-store <tenant> <operator> step <tree-id> <action> <upatch> <value.json>
//!   upatch-server-store <tenant> <operator> tree <tree-id>
//!
//!   CLICKHOUSE_URL  the HTTP interface of the test's ClickHouse.
//!
//! `<record.json>` is the body of a put, a shirudo.upatch.record/1. A
//! put prints `put`, or `unchanged` when the catalog already holds
//! what is put. A delete prints `deleted` and the version. A change the
//! store does not make prints why: `missing`, `elsewhere`, `several` or
//! `in a tree`.
//! A get prints the record as a reply holds it, or `missing`. A list
//! prints one line per version, the id and the version, and `more` when
//! versions follow.
//!
//! `step` appends a row about a tree as a change to it does: `<action>`
//! is `tree.create`, `tree.merge`, `upatch.add` or `upatch.delete`,
//! alone or with `.done` or `.failed`, `<upatch>` is empty for
//! `tree.create` and `tree.merge`, and `<value.json>` is the row's
//! value. `tree` prints what the service then knows of the tree:
//! `created`, with `merges` and its sources for a merged tree, `head`,
//! `open`, `merge failed` and one `holds` line per upatch, each with
//! what the row says, or `unknown`.
//!
//!   upatch-server-store <tenant> <operator> merged <tree-id>
//!
//! `merged` prints the trees of the tenant that merge the tree, one a
//! line.
//!
//! Exit status: 0; 1 when ClickHouse fails or holds a row the service
//! did not write; 2 for wrong usage or a record or value that is not
//! one.

use std::process::ExitCode;

use enroll_server::clickhouse::{ChError, ClickHouse};
use enroll_server::operator::Caller;
use enroll_server::upatch;
use enroll_server::upatch::{After, LIST_MAX, UPATCH_SCHEMA};
use enroll_server::upatch::{Creation, Entry, Failure, Merge, Open, Published, Store};

const USAGE: &str =
    "usage: CLICKHOUSE_URL=<url> upatch-server-store <tenant> <operator> <change> <argument>...";

/// What a run prints, or None for a command line that is not one.
type Outcome = Option<Result<String, ChError>>;

fn refused(result: Result<String, Failure>) -> Result<String, ChError> {
    match result {
        Ok(text) => Ok(text),
        Err(Failure::Missing) => Ok("missing".into()),
        Err(Failure::Elsewhere) => Ok("elsewhere".into()),
        Err(Failure::Several) => Ok("several".into()),
        Err(Failure::InTree) => Ok("in a tree".into()),
        Err(Failure::Unavailable(e)) => Err(e),
    }
}

async fn run(store: &Store, args: &[String]) -> Outcome {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let [tenant, operator, rest @ ..] = &args[..] else {
        return None;
    };
    let caller = Caller {
        tenant: tenant.to_string(),
        operator: operator.to_string(),
        expires: 0,
    };
    Some(match *rest {
        ["put", id, record] => {
            let upatch = upatch::parse_upatch(id, record.as_bytes()).ok()?;
            let put = store.put_upatch(&caller, &upatch).await;
            refused(put.map(|changed| if changed { "put" } else { "unchanged" }.to_string()))
        }
        ["delete", id, ref version @ ..] if version.len() <= 1 => {
            let deleted = store
                .delete_upatch(&caller, id, version.first().copied())
                .await;
            refused(deleted.map(|upatch| format!("deleted {}", upatch.version)))
        }
        ["get", id, ref version @ ..] if version.len() <= 1 => store
            .upatch(tenant, id, version.first().copied())
            .await
            .map(|found| match found {
                Some(upatch) => serde_json::to_string(&upatch.doc(Some(UPATCH_SCHEMA)))
                    .unwrap_or_else(|e| e.to_string()),
                None => "missing".into(),
            }),
        ["list", ref after @ ..] if after.len() <= 1 => {
            let after = match after.first() {
                Some(after) => After::parse(after)?,
                None => After::default(),
            };
            store.upatches(tenant, &after, None).await.map(|page| {
                let mut lines: Vec<String> = page
                    .items
                    .iter()
                    .map(|upatch| format!("{} {}", upatch.id, upatch.version))
                    .collect();
                if page.more {
                    lines.push("more".into());
                }
                lines.join("\n")
            })
        }
        ["step", tree_id, action, upatch, value] => if action.starts_with("tree.create") {
            let creation: Creation = serde_json::from_str(value).ok()?;
            store
                .log_creation(&caller, action, tree_id, &creation)
                .await
        } else if action.starts_with("tree.merge") {
            let merge: Merge = serde_json::from_str(value).ok()?;
            store.log_merge(&caller, action, tree_id, &merge).await
        } else {
            let entry: Entry = serde_json::from_str(value).ok()?;
            store
                .log_entry(&caller, action, tree_id, upatch, &entry)
                .await
        }
        .map(|()| "logged".to_string()),
        ["tree", tree_id] => store.tree_state(tenant, tree_id).await.map(|state| {
            let at = |published: &Option<Published>| match published {
                Some(p) => format!(
                    "generation {} seq {} {}",
                    p.generation,
                    p.head_seq,
                    &p.manifest_digest[p.manifest_digest.len() - 4..]
                ),
                None => "unpublished".to_string(),
            };
            let mut lines = Vec::new();
            if let Some(created) = &state.created {
                let mut line = format!(
                    "created {} accepts [{}]",
                    created.endpoint,
                    created.accepts.join(" ")
                );
                if !created.merge_from.is_empty() {
                    line.push_str(&format!(" merges [{}]", created.merge_from.join(" ")));
                }
                lines.push(line);
            }
            if state.head.is_some() {
                lines.push(format!("head {}", at(&state.head)));
            }
            match &state.open {
                Some(Open::Create(_)) => lines.push("open create".into()),
                Some(Open::Add(upatch, entry)) => {
                    lines.push(format!("open add {upatch} {}", entry.version));
                }
                Some(Open::Delete(upatch, entry)) => {
                    lines.push(format!("open delete {upatch} {}", entry.version));
                }
                Some(Open::Merge(_)) => lines.push("open merge".into()),
                None => {}
            }
            if state.merge_failed {
                lines.push("merge failed".into());
            }
            for (upatch, entry) in &state.upatches {
                lines.push(format!(
                    "holds {upatch} {} {}",
                    entry.version,
                    at(&entry.published)
                ));
            }
            if lines.is_empty() {
                lines.push("unknown".into());
            }
            lines.join("\n")
        }),
        ["merged", tree_id] => store
            .merged_from(tenant, tree_id)
            .await
            .map(|trees| trees.join("\n")),
        _ => return None,
    })
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(url) = std::env::var("CLICKHOUSE_URL") else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let store = match ClickHouse::new(&url, None, None, None) {
        Ok(clickhouse) => Store::new(clickhouse, LIST_MAX),
        Err(why) => {
            eprintln!("upatch-server-store: {why}");
            return ExitCode::from(2);
        }
    };
    match run(&store, &args).await {
        None => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Some(Ok(text)) => {
            if !text.is_empty() {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Some(Err(e)) => {
            eprintln!("upatch-server-store: {e}");
            ExitCode::FAILURE
        }
    }
}

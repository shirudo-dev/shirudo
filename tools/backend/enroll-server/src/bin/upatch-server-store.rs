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
//!
//!   CLICKHOUSE_URL  the HTTP interface of the test's ClickHouse.
//!
//! `<record.json>` is the body of a put, a shirudo.upatch.record/1. A
//! put prints `put`, or `unchanged` when the catalog already holds
//! what is put. A delete prints `deleted` and the version. A change the
//! store does not make prints why: `missing`, `elsewhere` or `several`.
//! A get prints the record as a reply holds it, or `missing`. A list
//! prints one line per version, the id and the version, and `more` when
//! versions follow. Exit status: 0; 1 when ClickHouse fails; 2 for
//! wrong usage or a record that is not one.

use std::process::ExitCode;

use enroll_server::clickhouse::{ChError, ClickHouse};
use enroll_server::tree::jwt::Caller;
use enroll_server::upatch::proto::{self, After, UPATCH_SCHEMA};
use enroll_server::upatch::store::{Failure, Store};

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
    };
    Some(match *rest {
        ["put", id, record] => {
            let upatch = proto::parse_upatch(id, record.as_bytes()).ok()?;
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
            store.upatches(tenant, &after).await.map(|page| {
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
        Ok(clickhouse) => Store::new(clickhouse),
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

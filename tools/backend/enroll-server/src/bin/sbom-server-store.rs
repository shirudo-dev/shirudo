// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! sbom-server-store -- make one change or one lookup the way the SBOM
//! service does once it has checked a call and run its job, for
//! tools/backend/test/sbom-server.sh, which runs it against a real
//! ClickHouse. It is a test program and is not installed.
//!
//!   sbom-server-store <tenant> put <image> <sha256> <built_at>
//!   sbom-server-store <tenant> get <image>
//!   sbom-server-store <tenant> delete <image>
//!   sbom-server-store <tenant> list <limit> [<image>]
//!   sbom-server-store <tenant> findings <image> <limit> [<finding>]
//!
//!   CLICKHOUSE_URL  the HTTP interface of the test's ClickHouse.
//!
//! `<image>` is `<image_id>/<image_version>/<root>`, with `-` for an
//! image without a root, as the `next` of a list of images gives it,
//! and `<finding>` is the `next` of a list of findings. `<built_at>` is
//! in seconds since the epoch.
//!
//! A put prints `pending` when it wrote the image's row and `kept` when
//! the image had one. A get prints the image as a reply holds it, or
//! `missing`. A delete prints `deleted`, or `missing`. A list prints
//! one line per image, its place and its state, and `next` with the
//! place to go on after when images follow. `findings` prints the
//! image's state, one line per finding and `next` the same way.
//!
//! Exit status: 0; 1 when ClickHouse fails or holds a row the jobs did
//! not write; 2 for wrong usage.

use std::process::ExitCode;

use enroll_server::clickhouse::{ChError, ClickHouse, Page};
use enroll_server::sbom::names::{self, FindingPlace, Key};
use enroll_server::sbom::proto::{IMAGE_SCHEMA, Image, LIST_FINDINGS_MAX, LIST_IMAGES_MAX, State};
use enroll_server::sbom::store::{SBOM_FORMAT, Store};

const USAGE: &str = "usage: CLICKHOUSE_URL=<url> sbom-server-store <tenant> <change> <argument>...";

/// What a run prints, or None for a command line that is not one.
type Outcome = Option<Result<String, ChError>>;

fn limit(text: &str) -> Option<usize> {
    text.parse().ok().filter(|limit| *limit > 0)
}

async fn put(store: &Store, tenant: &str, key: Key, sha: &str, at: u64) -> Result<String, ChError> {
    if store.image(tenant, &key).await?.is_some() {
        return Ok("kept".into());
    }
    let image = Image {
        key,
        sbom_format: SBOM_FORMAT.to_string(),
        sbom_sha256: sha.to_string(),
        built_at: at,
        state: State::Pending,
        scanned_at: 0,
        db_version: String::new(),
    };
    store.put_pending(tenant, &image).await?;
    Ok("pending".into())
}

async fn findings(
    store: &Store,
    tenant: &str,
    key: &Key,
    after: &FindingPlace,
    limit: usize,
) -> Result<String, ChError> {
    let Some(image) = store.image(tenant, key).await? else {
        return Ok("missing".into());
    };
    let page = if image.state == State::Ok {
        store.findings(tenant, &image, after, Some(limit)).await?
    } else {
        Page {
            items: Vec::new(),
            more: false,
        }
    };
    let state = serde_json::to_string(&image.state).unwrap_or_default();
    let mut lines = vec![format!("state {}", state.trim_matches('"'))];
    for finding in &page.items {
        lines.push(format!(
            "{} {} {} [{}] {}",
            finding.vuln_id, finding.package, finding.installed, finding.fixed, finding.severity
        ));
    }
    if let Some(last) = page.items.last().filter(|_| page.more) {
        let place = FindingPlace::place(&last.vuln_id, &last.package);
        lines.push(format!("next {place}"));
    }
    Ok(lines.join("\n"))
}

async fn run(store: &Store, args: &[String]) -> Outcome {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let [tenant, rest @ ..] = &args[..] else {
        return None;
    };
    Some(match *rest {
        ["put", image, sha, at] if names::is_sha256(sha) => {
            put(store, tenant, Key::parse(image)?, sha, at.parse().ok()?).await
        }
        ["get", image] => {
            let found = store.image(tenant, &Key::parse(image)?).await;
            found.map(|found| match found {
                Some(image) => serde_json::to_string(&image.doc(Some(IMAGE_SCHEMA)))
                    .unwrap_or_else(|e| e.to_string()),
                None => "missing".into(),
            })
        }
        ["delete", image] => {
            let key = Key::parse(image)?;
            match store.image(tenant, &key).await {
                Ok(Some(_)) => store
                    .delete_image(tenant, &key)
                    .await
                    .map(|()| "deleted".to_string()),
                Ok(None) => Ok("missing".into()),
                Err(e) => Err(e),
            }
        }
        ["list", count, ref after @ ..] if after.len() <= 1 => {
            let after = match after.first() {
                Some(after) => Key::parse(after)?,
                None => Key::default(),
            };
            let listed = store.images(tenant, &after, Some(limit(count)?)).await;
            listed.map(|page| {
                let mut lines: Vec<String> = page
                    .items
                    .iter()
                    .map(|image| {
                        let state = serde_json::to_string(&image.state).unwrap_or_default();
                        format!("{} {}", image.key.place(), state.trim_matches('"'))
                    })
                    .collect();
                if let Some(last) = page.items.last().filter(|_| page.more) {
                    lines.push(format!("next {}", last.key.place()));
                }
                lines.join("\n")
            })
        }
        ["findings", image, count, ref after @ ..] if after.len() <= 1 => {
            let after = match after.first() {
                Some(after) => FindingPlace::parse(after)?,
                None => FindingPlace::default(),
            };
            let key = Key::parse(image)?;
            findings(store, tenant, &key, &after, limit(count)?).await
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
        Ok(clickhouse) => Store::new(clickhouse, LIST_IMAGES_MAX, LIST_FINDINGS_MAX),
        Err(why) => {
            eprintln!("sbom-server-store: {why}");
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
            eprintln!("sbom-server-store: {e}");
            ExitCode::FAILURE
        }
    }
}

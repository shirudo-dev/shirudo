// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! enroll-server-binding -- enroll one binding the way the service does
//! after it verified an answer, for tools/backend/test/enroll-server.sh,
//! which runs it against a real ClickHouse. It is a test program and is
//! not installed.
//!
//!   enroll-server-binding <ak_name> <ek_name> <node_id> <source> <tenant>
//!   enroll-server-binding token-tenant <token_sha256>
//!   enroll-server-binding aws-accounts <tenant>
//!
//!   CLICKHOUSE_URL  the HTTP interface of the test's ClickHouse.
//!
//! Prints `new`, `repeat` or `rebound`. `token-tenant` looks a token
//! up as the service does for one no policy names, and prints the
//! tenant of an operator's token that is not retired, or `none`.
//! `aws-accounts` prints the AWS accounts a tenant registers as the
//! service reads them, a line each: the account, the role, the regions,
//! the AMIs and the tags as JSON. Exit
//! status: 0; 1 when ClickHouse fails; 2 for wrong usage.

use std::process::ExitCode;

use enroll_server::clickhouse::ClickHouse;
use enroll_server::enroll::store::{Binding, Bindings, Outcome, Record};
use zeroize::Zeroizing;

const USAGE: &str = "usage: CLICKHOUSE_URL=<url> enroll-server-binding <ak_name> <ek_name> <node_id> <source> <tenant>
       CLICKHOUSE_URL=<url> enroll-server-binding token-tenant <token_sha256>
       CLICKHOUSE_URL=<url> enroll-server-binding aws-accounts <tenant>";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(url) = std::env::var("CLICKHOUSE_URL") else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let bindings = match ClickHouse::new(&url, None, None, None) {
        Ok(clickhouse) => Bindings::new(clickhouse),
        Err(why) => {
            eprintln!("enroll-server-binding: {why}");
            return ExitCode::from(2);
        }
    };
    if let [verb, digest] = args.as_slice()
        && verb == "token-tenant"
    {
        return match bindings.token_tenant(digest).await {
            Ok(tenant) => {
                println!("{}", tenant.as_deref().unwrap_or("none"));
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("enroll-server-binding: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if let [verb, tenant] = args.as_slice()
        && verb == "aws-accounts"
    {
        return match bindings.aws_accounts(tenant).await {
            Ok(accounts) => {
                for a in accounts {
                    println!(
                        "{} {} {} {} {}",
                        a.account,
                        a.role,
                        serde_json::json!(a.regions),
                        serde_json::json!(a.image_ids),
                        serde_json::json!(a.require_tags)
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("enroll-server-binding: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let [ak_name, ek_name, node_id, source, tenant] = args.as_slice() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let binding = Binding {
        ak_name: ak_name.clone(),
        ek_name: ek_name.clone(),
        node_id: node_id.clone(),
        source: source.clone(),
        tenant: tenant.clone(),
    };
    // Fixed values stand in for what a verified answer would give, with
    // the characters a row has to carry through JSON unharmed.
    let base = Record {
        provider: "tpm",
        ak_name: ak_name.clone(),
        ek_name: ek_name.clone(),
        node_id: node_id.clone(),
        source: source.clone(),
        tenant: tenant.clone(),
        subject: ek_name.clone(),
        boot_id: "0f0e0d0c-0b0a-0908-0706-050403020100".into(),
        report: "  OK    quote: \"signed\"\nverdict: ok\n".into(),
        ..Record::default()
    };
    let enrolled = Record {
        verdict: "enrolled",
        ek_public: "0001000b".into(),
        ek_certificate: "QUJD".into(),
        nonce: "11".repeat(32),
        credential: Zeroizing::new("22".repeat(32)),
        answer: "{\"kind\":\"shirudo-attestation\",\"note\":\"tab\\there, \\\\ and \u{00e9}\"}"
            .into(),
        ..base.clone()
    };
    let rebound = Record {
        verdict: "refused",
        reason: "rebound",
        answer_sha256: "33".repeat(32),
        ..base
    };
    match bindings.enroll(&binding, &enrolled, &rebound).await {
        Ok(outcome) => {
            println!(
                "{}",
                match outcome {
                    Outcome::New => "new",
                    Outcome::Repeat => "repeat",
                    Outcome::Rebound => "rebound",
                }
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("enroll-server-binding: {e}");
            ExitCode::FAILURE
        }
    }
}

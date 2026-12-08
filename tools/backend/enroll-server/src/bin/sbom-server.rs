// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! sbom-server -- the shirudo SBOM service.
//!
//!   sbom-server --listen=<addr>:<port> --cert=<pem> --key=<pem>
//!               --policy=<policy.json> --clickhouse=<url>
//!
//! Operators and image pipelines read an image and the findings of its
//! newest scan on --listen, and list their tenant's images, each call
//! under a token of the issuer the policy names. The service reads
//! shirudo.sbom_images and shirudo.sbom_vulns.
//!
//!   CLICKHOUSE_USER      the ClickHouse user, when it has one.
//!   CLICKHOUSE_KEY_FILE  a file holding that user's key.
//!   CLICKHOUSE_CA_FILE   PEM roots for an https ClickHouse. Default:
//!                        the system's.
//!
//! Exit status: 0 on SIGTERM, 1 when a file cannot be read or parsed or
//! the service cannot start, 2 for wrong usage.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use enroll_server::clock::system_clock;
use enroll_server::options::{self, Usage, read};
use enroll_server::sbom::policy::{POLICY_MAX, Policy};
use enroll_server::sbom::service::{OperatorApi, Service};
use enroll_server::server;
use enroll_server::tree::jwt::{KEYS_FILE_MAX, Keys};
use tokio::net::TcpListener;
use tracing::info;

const USAGE: &str = "usage: sbom-server --listen=<addr>:<port> --cert=<pem> --key=<pem> \
--policy=<policy.json> --clickhouse=<url>";

struct Options {
    listen: SocketAddr,
    cert: PathBuf,
    key: PathBuf,
    policy: PathBuf,
    clickhouse: String,
}

fn parse_options(args: &[String]) -> Result<Options, Usage> {
    let names = ["--listen", "--cert", "--key", "--policy", "--clickhouse"];
    let mut given = options::parse(args, &names)?;
    Ok(Options {
        listen: given.addr("--listen")?,
        cert: given.path("--cert")?,
        key: given.path("--key")?,
        policy: given.path("--policy")?,
        clickhouse: given.need("--clickhouse")?,
    })
}

async fn run(options: Options) -> Result<(), String> {
    let policy = Policy::parse(&read(&options.policy, POLICY_MAX)?)
        .map_err(|e| format!("policy {}: {e}", options.policy.display()))?;
    let tls = server::tls_config(
        &read(&options.cert, 1 << 20)?,
        &read(&options.key, 1 << 20)?,
    )?;
    let keys_file = Path::new(&policy.tokens.keys_file);
    let keys = Keys::parse(&read(keys_file, KEYS_FILE_MAX)?)
        .map_err(|e| format!("keys {}: {e}", keys_file.display()))?;
    let clickhouse = options::clickhouse(&options.clickhouse)?;
    let service = Arc::new(Service::new(policy, keys, clickhouse, system_clock()));

    let listener = TcpListener::bind(options.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", options.listen))?;
    let shutdown = server::terminated()?;
    info!(listen = %options.listen, "serving");
    server::serve(
        listener,
        tls,
        Arc::new(OperatorApi(service)),
        server::Timeouts::default(),
        shutdown,
    )
    .await;
    Ok(())
}

fn main() -> ExitCode {
    options::run("sbom-server", USAGE, parse_options, run)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    const ALL: [&str; 5] = [
        "--listen=127.0.0.1:8447",
        "--cert=/c.pem",
        "--key=/k.pem",
        "--policy=/p.json",
        "--clickhouse=http://127.0.0.1:8123",
    ];

    #[test]
    fn the_documented_usage_parses() {
        let options = parse_options(&args(&ALL)).ok().unwrap();
        assert_eq!(options.listen, "127.0.0.1:8447".parse().unwrap());
        assert_eq!(options.cert, PathBuf::from("/c.pem"));
        assert_eq!(options.key, PathBuf::from("/k.pem"));
        assert_eq!(options.policy, PathBuf::from("/p.json"));
        assert_eq!(options.clickhouse, "http://127.0.0.1:8123");

        let spaced = [
            "--listen",
            "127.0.0.1:8447",
            "--cert",
            "/c.pem",
            "--key",
            "/k.pem",
            "--policy",
            "/p.json",
            "--clickhouse",
            "http://127.0.0.1:8123",
        ];
        assert!(parse_options(&args(&spaced)).is_ok());
    }

    #[test]
    fn wrong_usage() {
        for n in 0..ALL.len() {
            let mut missing = ALL.to_vec();
            missing.remove(n);
            assert!(matches!(
                parse_options(&args(&missing)),
                Err(Usage::Wrong(_))
            ));
        }
        for extra in [
            "--verbose=1",
            "stray",
            "--listen=127.0.0.1:1",
            "--admin-listen=127.0.0.1:1",
            "--store=s3://b",
            "--registry-auth=/a.json",
        ] {
            let mut list = ALL.to_vec();
            list.push(extra);
            assert!(
                matches!(parse_options(&args(&list)), Err(Usage::Wrong(_))),
                "{extra}"
            );
        }
        let mut bad = ALL.to_vec();
        bad[0] = "--listen=localhost";
        assert!(matches!(parse_options(&args(&bad)), Err(Usage::Wrong(_))));
        assert!(matches!(
            parse_options(&args(&["--help"])),
            Err(Usage::Help)
        ));
    }
}

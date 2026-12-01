// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! tree-server -- the shirudo tree service.
//!
//!   tree-server --listen=<addr>:<port> --admin-listen=<addr>:<port>
//!               --cert=<pem> --key=<pem> --policy=<policy.json>
//!               --clickhouse=<url>
//!
//! Nodes ask on --listen which tree they follow. Operators store
//! trees, groups and node bindings on --admin-listen, each call under
//! a token of the issuer the policy names. Both listeners present the
//! same certificate.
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
use enroll_server::server;
use enroll_server::tree::jwt::{KEYS_FILE_MAX, Keys};
use enroll_server::tree::policy::{POLICY_MAX, Policy};
use enroll_server::tree::service::{NodeApi, OperatorApi, Service};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::info;

const USAGE: &str = "usage: tree-server --listen=<addr>:<port> --admin-listen=<addr>:<port> \
--cert=<pem> --key=<pem> --policy=<policy.json> --clickhouse=<url>";

struct Options {
    listen: SocketAddr,
    admin_listen: SocketAddr,
    cert: PathBuf,
    key: PathBuf,
    policy: PathBuf,
    clickhouse: String,
}

fn parse_options(args: &[String]) -> Result<Options, Usage> {
    let names = [
        "--listen",
        "--admin-listen",
        "--cert",
        "--key",
        "--policy",
        "--clickhouse",
    ];
    let mut given = options::parse(args, &names)?;
    Ok(Options {
        listen: given.addr("--listen")?,
        admin_listen: given.addr("--admin-listen")?,
        cert: given.path("--cert")?,
        key: given.path("--key")?,
        policy: given.path("--policy")?,
        clickhouse: given.need("--clickhouse")?,
    })
}

async fn listen(addr: SocketAddr) -> Result<TcpListener, String> {
    TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot listen on {addr}: {e}"))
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

    let nodes = listen(options.listen).await?;
    let operators = listen(options.admin_listen).await?;
    let shutdown = server::terminated()?;
    info!(listen = %options.listen, admin_listen = %options.admin_listen, "serving");

    // One signal stops both listeners.
    let (stop, _) = watch::channel(false);
    let stopped = |mut stopping: watch::Receiver<bool>| async move {
        let _ = stopping.changed().await;
    };
    let timeouts = server::Timeouts::default();
    let nodes = tokio::spawn(server::serve(
        nodes,
        tls.clone(),
        Arc::new(NodeApi(service.clone())),
        timeouts,
        stopped(stop.subscribe()),
    ));
    let operators = tokio::spawn(server::serve(
        operators,
        tls,
        Arc::new(OperatorApi(service)),
        timeouts,
        stopped(stop.subscribe()),
    ));
    shutdown.await;
    let _ = stop.send(true);
    let _ = tokio::join!(nodes, operators);
    Ok(())
}

fn main() -> ExitCode {
    options::run("tree-server", USAGE, parse_options, run)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    const ALL: [&str; 6] = [
        "--listen=10.0.0.5:8444",
        "--admin-listen=127.0.0.1:8445",
        "--cert=/c.pem",
        "--key=/k.pem",
        "--policy=/p.json",
        "--clickhouse=http://127.0.0.1:8123",
    ];

    #[test]
    fn the_documented_usage_parses() {
        let options = parse_options(&args(&ALL)).ok().unwrap();
        assert_eq!(options.listen, "10.0.0.5:8444".parse().unwrap());
        assert_eq!(options.admin_listen, "127.0.0.1:8445".parse().unwrap());
        assert_eq!(options.policy, PathBuf::from("/p.json"));
        assert_eq!(options.clickhouse, "http://127.0.0.1:8123");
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
        for extra in ["--verbose=1", "stray", "--admin-listen=127.0.0.1:1"] {
            let mut list = ALL.to_vec();
            list.push(extra);
            assert!(
                matches!(parse_options(&args(&list)), Err(Usage::Wrong(_))),
                "{extra}"
            );
        }
        let mut bad = ALL.to_vec();
        bad[1] = "--admin-listen=localhost";
        assert!(matches!(parse_options(&args(&bad)), Err(Usage::Wrong(_))));
        assert!(matches!(
            parse_options(&args(&["--help"])),
            Err(Usage::Help)
        ));
    }
}

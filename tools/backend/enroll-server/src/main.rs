// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! enroll-server -- the shirudo enrollment service.
//!
//!   enroll-server --listen=<addr>:<port> --cert=<pem> --key=<pem>
//!                 --policy=<policy.json> --clickhouse=<url>
//!
//!   SHIRUDO              the operator's shirudo binary, for attest
//!                        challenge and attest verify. Default: shirudo.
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
use std::time::Duration;

use enroll_server::clock::system_clock;
use enroll_server::command::{Setup, Shirudo};
use enroll_server::enroll::ec2::{Ec2, Roles, SdkEc2};
use enroll_server::enroll::policy::{POLICY_MAX, Policy};
use enroll_server::enroll::service::Service;
use enroll_server::enroll::session::TokenKey;
use enroll_server::options::{self, Usage, env, read};
use enroll_server::server;
use tracing::info;

const USAGE: &str = "usage: enroll-server --listen=<addr>:<port> --cert=<pem> --key=<pem> \
--policy=<policy.json> --clickhouse=<url>";

/// A challenge or a verification takes well under a second.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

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
    if let Some(tpm) = &policy.tpm {
        // Found now, not at the first enrollment.
        read(Path::new(&tpm.ek_ca), 16 << 20)?;
    }
    let clickhouse = options::clickhouse(&options.clickhouse)?;

    let roles = policy.aws_roles.as_ref().map(|roles| Roles {
        partition: roles.partition.clone(),
        session_name: roles.session_name.clone(),
    });
    let ec2: Option<Arc<dyn Ec2>> = if policy.aws.is_some() || roles.is_some() {
        let regions = policy.aws.as_ref().map(|aws| aws.regions.as_slice());
        Some(Arc::new(
            SdkEc2::new(regions.unwrap_or_default(), roles).await,
        ))
    } else {
        None
    };
    let program = PathBuf::from(env("SHIRUDO").unwrap_or_else(|| "shirudo".into()));
    let shirudo = Shirudo::new(Setup {
        program,
        slots: policy.limits.commands,
        timeout: COMMAND_TIMEOUT,
        env: Vec::new(),
        // A report is the command's standard output.
        stderr_max: 0,
        scratch: "enroll-server-",
    });
    let key = TokenKey::generate().map_err(|_| "cannot draw the session token key".to_string())?;
    let service = Arc::new(Service::new(
        policy,
        key,
        shirudo,
        ec2,
        clickhouse,
        system_clock(),
    ));

    let listener = tokio::net::TcpListener::bind(options.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", options.listen))?;
    let shutdown = server::terminated()?;
    info!(listen = %options.listen, "serving");
    server::serve(
        listener,
        tls,
        service,
        server::Timeouts::default(),
        shutdown,
    )
    .await;
    Ok(())
}

fn main() -> ExitCode {
    options::run("enroll-server", USAGE, parse_options, run)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    const ALL: [&str; 5] = [
        "--listen=127.0.0.1:8443",
        "--cert=/c.pem",
        "--key=/k.pem",
        "--policy=/p.json",
        "--clickhouse=http://127.0.0.1:8123",
    ];

    #[test]
    fn the_documented_usage_parses() {
        let options = parse_options(&args(&ALL)).ok().unwrap();
        assert_eq!(options.listen, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(options.clickhouse, "http://127.0.0.1:8123");
        let spaced = parse_options(&args(&[
            "--listen",
            "[::1]:1",
            "--cert",
            "c",
            "--key",
            "k",
            "--policy",
            "p",
            "--clickhouse",
            "http://h",
        ]));
        assert!(spaced.is_ok());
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
        for extra in ["--verbose=1", "stray", "--listen=127.0.0.1:1", "--key"] {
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

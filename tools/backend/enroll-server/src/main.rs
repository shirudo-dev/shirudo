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
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use enroll_server::clickhouse::{self, ClickHouse};
use enroll_server::ec2::{Ec2, SdkEc2};
use enroll_server::enroll::{Service, system_clock};
use enroll_server::policy::{POLICY_MAX, Policy};
use enroll_server::server;
use enroll_server::shirudo::Shirudo;
use enroll_server::token::TokenKey;
use tokio::signal::unix::{SignalKind, signal};
use tracing::info;
use zeroize::Zeroizing;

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

enum Usage {
    Help,
    Wrong(String),
}

fn parse_options(args: &[String]) -> Result<Options, Usage> {
    let (mut listen, mut cert, mut key, mut policy, mut clickhouse) =
        (None, None, None, None, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            return Err(Usage::Help);
        }
        // --name=value, or --name value.
        let (name, value) = match arg.split_once('=') {
            Some((name, value)) => (name, value.to_string()),
            None => match args.next() {
                Some(value) if arg.starts_with("--") => (arg.as_str(), value.clone()),
                _ => return Err(Usage::Wrong(format!("unexpected argument '{arg}'"))),
            },
        };
        let slot = match name {
            "--listen" => &mut listen,
            "--cert" => &mut cert,
            "--key" => &mut key,
            "--policy" => &mut policy,
            "--clickhouse" => &mut clickhouse,
            _ => return Err(Usage::Wrong(format!("unknown option '{name}'"))),
        };
        if slot.replace(value).is_some() {
            return Err(Usage::Wrong(format!("{name} given twice")));
        }
    }
    let need = |value: Option<String>, name: &str| {
        value.ok_or_else(|| Usage::Wrong(format!("{name} is required")))
    };
    let listen = need(listen, "--listen")?;
    Ok(Options {
        listen: listen
            .parse()
            .map_err(|_| Usage::Wrong(format!("--listen: '{listen}' is not <addr>:<port>")))?,
        cert: need(cert, "--cert")?.into(),
        key: need(key, "--key")?.into(),
        policy: need(policy, "--policy")?.into(),
        clickhouse: need(clickhouse, "--clickhouse")?,
    })
}

fn read(path: &PathBuf, max: usize) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() > max {
        return Err(format!("{} is larger than {max} bytes", path.display()));
    }
    Ok(bytes)
}

/// A variable that is set and not empty.
fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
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
        read(&PathBuf::from(&tpm.ek_ca), 16 << 20)?;
    }

    let key = match env("CLICKHOUSE_KEY_FILE") {
        Some(path) => {
            let text = Zeroizing::new(
                std::fs::read_to_string(&path)
                    .map_err(|e| format!("cannot read CLICKHOUSE_KEY_FILE {path}: {e}"))?,
            );
            Some(Zeroizing::new(
                text.trim_end_matches(['\r', '\n']).to_string(),
            ))
        }
        None => None,
    };
    let clickhouse_tls = if options.clickhouse.starts_with("https:") {
        let ca = match env("CLICKHOUSE_CA_FILE") {
            Some(path) => Some(read(&PathBuf::from(path), 16 << 20)?),
            None => None,
        };
        Some(clickhouse::tls_config(ca.as_deref())?)
    } else {
        None
    };
    let clickhouse = ClickHouse::new(
        &options.clickhouse,
        env("CLICKHOUSE_USER"),
        key,
        clickhouse_tls,
    )?;

    let ec2: Option<Arc<dyn Ec2>> = match &policy.aws {
        Some(aws) => Some(Arc::new(SdkEc2::new(&aws.regions).await)),
        None => None,
    };
    let program = PathBuf::from(env("SHIRUDO").unwrap_or_else(|| "shirudo".into()));
    let shirudo = Shirudo::new(program, policy.limits.commands, COMMAND_TIMEOUT);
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
    let mut term =
        signal(SignalKind::terminate()).map_err(|e| format!("cannot wait for SIGTERM: {e}"))?;
    let mut int =
        signal(SignalKind::interrupt()).map_err(|e| format!("cannot wait for SIGINT: {e}"))?;
    info!(listen = %options.listen, "serving");
    let shutdown = async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    };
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
    let args: Vec<String> = std::env::args().skip(1).collect();
    let options = match parse_options(&args) {
        Ok(options) => options,
        Err(Usage::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(Usage::Wrong(why)) => {
            eprintln!("enroll-server: {why}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("enroll-server: cannot start: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(options)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("enroll-server: {why}");
            ExitCode::FAILURE
        }
    }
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

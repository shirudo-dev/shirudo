// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! sbom-server -- the shirudo SBOM service.
//!
//!   sbom-server --listen=<addr>:<port> --cert=<pem> --key=<pem>
//!               --policy=<policy.json> --clickhouse=<url>
//!
//! Operators and image pipelines store the SBOM of an image on
//! --listen, read back the image and the findings of its newest scan,
//! and remove an image, each call under a token of the issuer the
//! policy names. The service writes the SBOM store by running
//! jobs/sbom-put and jobs/sbom-delete from the directory the policy
//! names, and reads shirudo.sbom_images and shirudo.sbom_vulns.
//!
//!   CLICKHOUSE_USER      the ClickHouse user, when it has one.
//!   CLICKHOUSE_KEY_FILE  a file holding that user's key.
//!   CLICKHOUSE_CA_FILE   PEM roots for an https ClickHouse. Default:
//!                        the system's.
//!
//! A job gets PATH and, of the service's environment, what the jobs
//! read to reach ClickHouse and the store: CLICKHOUSE_CLIENT,
//! CLICKHOUSE_HOST, CLICKHOUSE_USER, CLICKHOUSE_PASSWORD, S3_CLIENT,
//! HOME and every variable whose name starts with AWS_. It gets nothing
//! else: not the key file's name, and no token.
//!
//! Exit status: 0 on SIGTERM, 1 when a file cannot be read or parsed or
//! the service cannot start, 2 for wrong usage.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use enroll_server::clock::system_clock;
use enroll_server::options::{self, Usage, read};
use enroll_server::sbom::jobs::Jobs;
use enroll_server::sbom::policy::{POLICY_MAX, Policy};
use enroll_server::sbom::service::{OperatorApi, Service};
use enroll_server::server;
use enroll_server::shirudo::{Setup, Shirudo};
use enroll_server::tree::jwt::{KEYS_FILE_MAX, Keys};
use tokio::net::TcpListener;
use tracing::info;

const USAGE: &str = "usage: sbom-server --listen=<addr>:<port> --cert=<pem> --key=<pem> \
--policy=<policy.json> --clickhouse=<url>";

/// How much of what a failed job said goes into the log.
const SAID_MAX: usize = 2048;

/// The variables a job gets of the service's environment, beside PATH
/// and those that start with `AWS_`.
const JOB_ENV: [&str; 6] = [
    "CLICKHOUSE_CLIENT",
    "CLICKHOUSE_HOST",
    "CLICKHOUSE_USER",
    "CLICKHOUSE_PASSWORD",
    "S3_CLIENT",
    "HOME",
];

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

/// What a job finds in its environment beside PATH, of the variables
/// the service has.
fn job_env(vars: impl Iterator<Item = (OsString, OsString)>) -> Vec<(OsString, OsString)> {
    vars.filter(|(name, value)| {
        let name = name.to_string_lossy();
        !value.is_empty() && (JOB_ENV.contains(&name.as_ref()) || name.starts_with("AWS_"))
    })
    .collect()
}

/// Finds the two jobs now, not at the first put.
fn check_jobs(jobs: &Jobs) -> Result<(), String> {
    for program in jobs.programs() {
        std::fs::File::open(program)
            .map_err(|e| format!("cannot read {}: {e}", program.display()))?;
    }
    Ok(())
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
    let runner = Shirudo::new(Setup {
        // Each run names its job.
        program: PathBuf::new(),
        slots: policy.limits.jobs,
        timeout: Duration::from_secs(policy.limits.command_timeout_s),
        env: job_env(std::env::vars_os()),
        stderr_max: SAID_MAX,
        scratch: "sbom-server-",
    });
    let jobs = Jobs::new(runner, Path::new(&policy.jobs_dir), &policy.store);
    check_jobs(&jobs)?;
    let store = policy.store.clone();
    let service = Arc::new(Service::new(policy, keys, clickhouse, jobs, system_clock()));

    let listener = TcpListener::bind(options.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", options.listen))?;
    let shutdown = server::terminated()?;
    info!(listen = %options.listen, store, "serving");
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
    fn what_a_job_finds_in_its_environment() {
        let service = [
            ("CLICKHOUSE_CLIENT", "clickhouse-client --secure"),
            ("CLICKHOUSE_HOST", "clickhouse.test"),
            ("CLICKHOUSE_USER", "sbom"),
            ("CLICKHOUSE_PASSWORD", "of-the-jobs"),
            ("CLICKHOUSE_KEY_FILE", "/run/credentials/clickhouse.key"),
            ("CLICKHOUSE_CA_FILE", "/etc/ca.pem"),
            ("S3_CLIENT", "aws --endpoint-url http://s3.test"),
            ("AWS_REGION", "eu-central-1"),
            ("AWS_ACCESS_KEY_ID", "AKIA"),
            ("AWS_PROFILE", ""),
            ("HOME", "/var/lib/sbom"),
            ("PATH", "/usr/bin"),
            ("SBOM_STORE", "s3://another"),
            ("TRIVY", "/usr/bin/trivy"),
            ("SHIRUDO", "/usr/bin/shirudo"),
            ("LD_PRELOAD", "/tmp/x.so"),
            ("XAWS_REGION", "x"),
        ];
        let vars = service
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)));
        let mut names: Vec<String> = job_env(vars)
            .iter()
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect();
        names.sort();
        // What the jobs read to reach ClickHouse and the store. The
        // store is the policy's, never a variable's, PATH is the
        // runner's to pass, and a variable that is empty is not set.
        assert_eq!(
            names,
            [
                "AWS_ACCESS_KEY_ID",
                "AWS_REGION",
                "CLICKHOUSE_CLIENT",
                "CLICKHOUSE_HOST",
                "CLICKHOUSE_PASSWORD",
                "CLICKHOUSE_USER",
                "HOME",
                "S3_CLIENT"
            ]
        );
    }

    #[test]
    fn the_jobs_are_found_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let runner = Shirudo::new(Setup {
            program: PathBuf::new(),
            slots: 1,
            timeout: Duration::from_secs(1),
            env: Vec::new(),
            stderr_max: 0,
            scratch: "sbom-server-",
        });
        let jobs = Jobs::new(runner, dir.path(), "file:///store");
        assert!(check_jobs(&jobs).unwrap_err().contains("sbom-put"));
        std::fs::write(dir.path().join("sbom-put"), "").unwrap();
        assert!(check_jobs(&jobs).unwrap_err().contains("sbom-delete"));
        std::fs::write(dir.path().join("sbom-delete"), "").unwrap();
        assert_eq!(check_jobs(&jobs), Ok(()));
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

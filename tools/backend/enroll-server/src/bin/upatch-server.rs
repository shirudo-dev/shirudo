// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! upatch-server -- the shirudo upatch service.
//!
//!   upatch-server --listen=<addr>:<port> --cert=<pem> --key=<pem>
//!                 --policy=<policy.json> --clickhouse=<url>
//!                 [--registry-auth=<auth.json>] [--registry-ca=<pem>]
//!
//! Operators keep the catalog of their tenant's upatches on --listen,
//! have the service publish trees and add upatches to them, each call
//! under a token of the issuer the policy names. The service signs a
//! tenant's trees with the key in the keys directory the policy names
//! for the tenant, by running shirudo.
//!
//!   SHIRUDO              the shirudo binary of an operator, for bpm
//!                        tree create, append and show. Default:
//!                        shirudo.
//!   SHIRUDO_BUILD        the shirudo-build helper, when it is not where
//!                        that binary looks for it.
//!   CLICKHOUSE_USER      the ClickHouse user, when it has one.
//!   CLICKHOUSE_KEY_FILE  a file holding that user's key.
//!   CLICKHOUSE_CA_FILE   PEM roots for an https ClickHouse. Default:
//!                        the system's.
//!
//! --registry-auth names the file shirudo reads the registry's
//! credentials from, as REGISTRY_AUTH_FILE, and --registry-ca the PEM
//! roots it trusts the registry under, as BPM_OCI_CA_FILE. Without
//! --registry-auth shirudo is given DOCKER_CONFIG, an empty directory
//! of the service's: left to itself it would look for the Docker
//! configuration of the service's user, or of root. shirudo gets
//! nothing else of the service's environment but PATH.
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
use enroll_server::options::{self, Usage, env, read};
use enroll_server::server;
use enroll_server::shirudo::{Setup, Shirudo};
use enroll_server::tree::jwt::{KEYS_FILE_MAX, Keys};
use enroll_server::upatch::policy::{POLICY_MAX, Policy};
use enroll_server::upatch::service::{OperatorApi, Service};
use tokio::net::TcpListener;
use tracing::info;

const USAGE: &str = "usage: upatch-server --listen=<addr>:<port> --cert=<pem> --key=<pem> \
--policy=<policy.json> --clickhouse=<url> [--registry-auth=<auth.json>] [--registry-ca=<pem>]";

/// How much of what a failed command said goes into the log.
const SAID_MAX: usize = 2048;

struct Options {
    listen: SocketAddr,
    cert: PathBuf,
    key: PathBuf,
    policy: PathBuf,
    clickhouse: String,
    registry_auth: Option<PathBuf>,
    registry_ca: Option<PathBuf>,
}

fn parse_options(args: &[String]) -> Result<Options, Usage> {
    let names = [
        "--listen",
        "--cert",
        "--key",
        "--policy",
        "--clickhouse",
        "--registry-auth",
        "--registry-ca",
    ];
    let mut given = options::parse(args, &names)?;
    Ok(Options {
        listen: given.addr("--listen")?,
        cert: given.path("--cert")?,
        key: given.path("--key")?,
        policy: given.path("--policy")?,
        clickhouse: given.need("--clickhouse")?,
        registry_auth: given.take("--registry-auth").map(PathBuf::from),
        registry_ca: given.take("--registry-ca").map(PathBuf::from),
    })
}

/// What shirudo finds in its environment beside PATH: where its helper
/// is, and how it reaches the registry. `no_credentials` is an empty
/// directory: without an auth file shirudo reads
/// `$HOME/.docker/config.json`, and `/root/.docker/config.json` where
/// HOME is not set, so it is told to look there instead.
fn command_env(
    options: &Options,
    no_credentials: &Path,
) -> Result<Vec<(OsString, OsString)>, String> {
    let mut vars = Vec::new();
    if let Some(helper) = env("SHIRUDO_BUILD") {
        vars.push(("SHIRUDO_BUILD".into(), helper.into()));
    }
    if options.registry_auth.is_none() {
        vars.push(("DOCKER_CONFIG".into(), no_credentials.into()));
    }
    let files = [
        ("REGISTRY_AUTH_FILE", &options.registry_auth),
        ("BPM_OCI_CA_FILE", &options.registry_ca),
    ];
    for (name, path) in files {
        let Some(path) = path else { continue };
        // Found now, not at the first publish. A command runs in a
        // directory of its own, so the path is made absolute.
        let path = std::fs::canonicalize(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        std::fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        vars.push((name.into(), path.into_os_string()));
    }
    Ok(vars)
}

/// Finds the certificate and the key of every tenant now, not at a
/// tenant's first publish.
fn check_keys(policy: &Policy) -> Result<(), String> {
    for (name, tenant) in &policy.tenants {
        for file in ["cert.der", "signing_key.pem"] {
            let path = Path::new(&tenant.keys_dir).join(file);
            std::fs::File::open(&path)
                .map_err(|e| format!("tenant {name}: cannot read {}: {e}", path.display()))?;
        }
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
    check_keys(&policy)?;
    // Removed when the service stops.
    let no_credentials = tempfile::Builder::new()
        .prefix("upatch-server-registry-")
        .tempdir()
        .map_err(|e| format!("cannot make a directory: {e}"))?;
    let shirudo = Shirudo::new(Setup {
        program: PathBuf::from(env("SHIRUDO").unwrap_or_else(|| "shirudo".into())),
        // The service publishes one change at a time.
        slots: 1,
        timeout: Duration::from_secs(policy.limits.command_timeout_s),
        env: command_env(&options, no_credentials.path())?,
        stderr_max: SAID_MAX,
        scratch: "upatch-server-",
    });
    let tenants = policy.tenants.len();
    let service = Arc::new(Service::new(
        policy,
        keys,
        clickhouse,
        shirudo,
        system_clock(),
    ));

    let listener = TcpListener::bind(options.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", options.listen))?;
    let shutdown = server::terminated()?;
    info!(listen = %options.listen, tenants, "serving");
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
    options::run("upatch-server", USAGE, parse_options, run)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    const ALL: [&str; 5] = [
        "--listen=127.0.0.1:8446",
        "--cert=/c.pem",
        "--key=/k.pem",
        "--policy=/p.json",
        "--clickhouse=http://127.0.0.1:8123",
    ];

    #[test]
    fn the_documented_usage_parses() {
        let options = parse_options(&args(&ALL)).ok().unwrap();
        assert_eq!(options.listen, "127.0.0.1:8446".parse().unwrap());
        assert_eq!(options.cert, PathBuf::from("/c.pem"));
        assert_eq!(options.key, PathBuf::from("/k.pem"));
        assert_eq!(options.policy, PathBuf::from("/p.json"));
        assert_eq!(options.clickhouse, "http://127.0.0.1:8123");
        assert_eq!((options.registry_auth, options.registry_ca), (None, None));

        let mut with = ALL.to_vec();
        with.extend(["--registry-auth=/a.json", "--registry-ca", "/ca.pem"]);
        let options = parse_options(&args(&with)).ok().unwrap();
        assert_eq!(options.registry_auth, Some(PathBuf::from("/a.json")));
        assert_eq!(options.registry_ca, Some(PathBuf::from("/ca.pem")));
    }

    #[test]
    fn what_a_command_finds_in_its_environment() {
        let dir = tempfile::tempdir().unwrap();
        let (auth, ca) = (dir.path().join("auth.json"), dir.path().join("ca.pem"));
        std::fs::write(&auth, "{}").unwrap();
        std::fs::write(&ca, "").unwrap();
        let empty = dir.path().join("empty");
        let named = |vars: &[(OsString, OsString)], name: &str| {
            vars.iter()
                .find(|(var, _)| var == name)
                .map(|(_, value)| PathBuf::from(value))
        };
        // Without an auth file, shirudo is kept from the Docker
        // configuration it would look for on its own.
        let mut options = parse_options(&args(&ALL)).ok().unwrap();
        let vars = command_env(&options, &empty).unwrap();
        assert_eq!(named(&vars, "DOCKER_CONFIG"), Some(empty.clone()));
        assert_eq!(named(&vars, "REGISTRY_AUTH_FILE"), None);
        assert_eq!(named(&vars, "BPM_OCI_CA_FILE"), None);

        options.registry_auth = Some(auth.clone());
        options.registry_ca = Some(ca.clone());
        let vars = command_env(&options, &empty).unwrap();
        assert_eq!(
            named(&vars, "REGISTRY_AUTH_FILE"),
            Some(auth.canonicalize().unwrap())
        );
        assert_eq!(named(&vars, "DOCKER_CONFIG"), None);
        assert_eq!(
            named(&vars, "BPM_OCI_CA_FILE"),
            Some(ca.canonicalize().unwrap())
        );
        // Never the variables that hold a credential themselves.
        assert!(!vars.iter().any(|(var, _)| {
            let var = var.to_string_lossy();
            var.contains("PASSWORD") || var.contains("TOKEN") || var.contains("USERNAME")
        }));
        options.registry_ca = Some(dir.path().join("none.pem"));
        let missing = command_env(&options, &empty).unwrap_err();
        assert!(missing.contains("none.pem"));
    }

    #[test]
    fn the_keys_of_every_tenant_are_found_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().display();
        let policy = format!(
            r#"{{"tokens": {{"issuer": "i", "audience": "a", "keys_file": "/k"}},
                "registry": "r", "tenants": {{"acme": {{"namespace": "acme", "keys_dir": "{keys}"}}}}}}"#
        );
        let policy = Policy::parse(policy.as_bytes()).unwrap();
        assert!(check_keys(&policy).unwrap_err().contains("cert.der"));
        std::fs::write(dir.path().join("cert.der"), "").unwrap();
        let missing = check_keys(&policy).unwrap_err();
        assert!(missing.contains("tenant acme") && missing.contains("signing_key.pem"));
        std::fs::write(dir.path().join("signing_key.pem"), "").unwrap();
        assert_eq!(check_keys(&policy), Ok(()));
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

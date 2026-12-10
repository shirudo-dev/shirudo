// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! What the services' programs share: the option parser, the files and
//! variables a service reads at start, and what `main` does around
//! serving.

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::runtime::clickhouse::{self, ChError, ClickHouse};
use crate::runtime::file::read;
use crate::runtime::server::{self, Routes};

pub enum Usage {
    Help,
    Wrong(String),
}

/// The values a command line gave its options.
pub struct Given {
    values: Vec<(&'static str, Option<String>)>,
}

/// Reads a command line of `--name=value` and `--name value` options,
/// each one of `names` and given at most once.
pub fn parse(args: &[String], names: &[&'static str]) -> Result<Given, Usage> {
    let mut values: Vec<(&'static str, Option<String>)> =
        names.iter().map(|name| (*name, None)).collect();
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
        let Some((_, slot)) = values.iter_mut().find(|(known, _)| *known == name) else {
            return Err(Usage::Wrong(format!("unknown option '{name}'")));
        };
        if slot.replace(value).is_some() {
            return Err(Usage::Wrong(format!("{name} given twice")));
        }
    }
    Ok(Given { values })
}

impl Given {
    /// Takes the value of an option the command line may leave out.
    pub fn take(&mut self, name: &str) -> Option<String> {
        self.values
            .iter_mut()
            .find(|(known, _)| *known == name)
            .and_then(|(_, value)| value.take())
    }

    /// Takes the value of an option the command line must give.
    pub fn need(&mut self, name: &str) -> Result<String, Usage> {
        self.take(name)
            .ok_or_else(|| Usage::Wrong(format!("{name} is required")))
    }

    /// Takes a required option's value as `<addr>:<port>`.
    pub fn addr(&mut self, name: &str) -> Result<SocketAddr, Usage> {
        let value = self.need(name)?;
        value
            .parse()
            .map_err(|_| Usage::Wrong(format!("{name}: '{value}' is not <addr>:<port>")))
    }

    /// Takes a required option's value as a path.
    pub fn path(&mut self, name: &str) -> Result<PathBuf, Usage> {
        self.need(name).map(PathBuf::from)
    }
}

/// The TLS settings of a service, from the PEM files of its
/// certificate chain and its key, each of at most 1 MiB.
pub fn tls(cert: &Path, key: &Path) -> Result<Arc<rustls::ServerConfig>, String> {
    // The key's bytes are wiped once the configuration holds the key.
    let key = Zeroizing::new(read(key, 1 << 20)?);
    server::tls_config(&read(cert, 1 << 20)?, &key)
}

/// A listener on `addr`.
pub async fn listen(addr: SocketAddr) -> Result<TcpListener, String> {
    TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot listen on {addr}: {e}"))
}

/// Serves `routes` on `listener` until SIGTERM or SIGINT.
pub async fn serve<R: Routes>(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    routes: Arc<R>,
) -> Result<(), String> {
    let shutdown = server::terminated()?;
    let timeouts = server::Timeouts::default();
    server::serve(listener, tls, routes, timeouts, shutdown).await;
    Ok(())
}

/// The command line `list` makes.
pub fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// Checks a service's `parse` against `all`, a command line that gives
/// each of its options once: `parse` must refuse `all` without any one
/// of them and `all` with any of `extra`, and give help for `--help`.
/// It is for the tests of the services' programs, and says which
/// command line `parse` took.
pub fn check_usage<O>(
    parse: impl Fn(&[String]) -> Result<O, Usage>,
    all: &[&str],
    extra: &[&str],
) -> Result<(), String> {
    let refused = |list: &[&str]| matches!(parse(&args(list)), Err(Usage::Wrong(_)));
    for n in 0..all.len() {
        let mut missing = all.to_vec();
        missing.remove(n);
        if !refused(&missing) {
            return Err(format!("took {missing:?}"));
        }
    }
    for option in extra {
        let mut more = all.to_vec();
        more.push(option);
        if !refused(&more) {
            return Err(format!("took {more:?}"));
        }
    }
    match parse(&args(&["--help"])) {
        Err(Usage::Help) => Ok(()),
        _ => Err("gave no help for --help".into()),
    }
}

/// A variable that is set and not empty.
pub fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// The client for the ClickHouse at `url`, with the user of
/// CLICKHOUSE_USER, the key in CLICKHOUSE_KEY_FILE and, for an `https`
/// URL, the roots of CLICKHOUSE_CA_FILE or the system's.
pub fn clickhouse(url: &str) -> Result<ClickHouse, String> {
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
    let tls = if url.starts_with("https:") {
        let ca = match env("CLICKHOUSE_CA_FILE") {
            Some(path) => Some(read(Path::new(&path), 16 << 20)?),
            None => None,
        };
        Some(clickhouse::tls_config(ca.as_deref())?)
    } else {
        None
    };
    ClickHouse::new(url, env("CLICKHOUSE_USER"), key, tls)
}

/// What a service's `main` does: it reads the command line with
/// `parse`, sends the log to standard error and runs `serve` to its
/// end. The exit status is 0 when `serve` returns, 1 when it fails or
/// the service cannot start, and 2 for wrong usage.
pub fn run<O, F>(
    name: &str,
    usage: &str,
    parse: impl FnOnce(&[String]) -> Result<O, Usage>,
    serve: impl FnOnce(O) -> F,
) -> ExitCode
where
    F: Future<Output = Result<(), String>>,
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let options = match parse(&args) {
        Ok(options) => options,
        Err(Usage::Help) => {
            println!("{usage}");
            return ExitCode::SUCCESS;
        }
        Err(Usage::Wrong(why)) => {
            eprintln!("{name}: {why}\n{usage}");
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
            eprintln!("{name}: cannot start: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(serve(options)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{name}: {why}");
            ExitCode::FAILURE
        }
    }
}

/// What the `main` of a test program for a store does: it makes its
/// store with `make` from the ClickHouse of CLICKHOUSE_URL and runs the
/// command line with `run`, which gives None for one that is not one.
/// It prints what `run` gives and exits 0, or exits 1 when ClickHouse
/// fails and 2 for wrong usage.
pub async fn run_store<S>(
    name: &str,
    usage: &str,
    make: impl FnOnce(ClickHouse) -> S,
    run: impl AsyncFnOnce(&S, &[String]) -> Option<Result<String, ChError>>,
) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(url) = std::env::var("CLICKHOUSE_URL") else {
        eprintln!("{usage}");
        return ExitCode::from(2);
    };
    let store = match ClickHouse::new(&url, None, None, None) {
        Ok(clickhouse) => make(clickhouse),
        Err(why) => {
            eprintln!("{name}: {why}");
            return ExitCode::from(2);
        }
    };
    match run(&store, &args).await {
        None => {
            eprintln!("{usage}");
            ExitCode::from(2)
        }
        Some(Ok(text)) => {
            if !text.is_empty() {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Some(Err(e)) => {
            eprintln!("{name}: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAMES: [&str; 2] = ["--listen", "--policy"];

    fn wrong(list: &[&str]) -> String {
        match parse(&args(list), &NAMES) {
            Err(Usage::Wrong(why)) => why,
            _ => panic!("{list:?} was not refused"),
        }
    }

    #[test]
    fn both_forms_of_an_option() {
        let mut given = parse(&args(&["--listen=[::1]:1", "--policy", "p.json"]), &NAMES)
            .ok()
            .unwrap();
        assert_eq!(given.addr("--listen").ok(), "[::1]:1".parse().ok());
        assert_eq!(given.path("--policy").ok(), Some(PathBuf::from("p.json")));
        // A value is taken once.
        assert!(given.take("--policy").is_none());
    }

    #[test]
    fn what_a_command_line_may_not_hold() {
        assert_eq!(wrong(&["--verbose=1"]), "unknown option '--verbose'");
        assert_eq!(wrong(&["stray"]), "unexpected argument 'stray'");
        assert_eq!(wrong(&["--policy"]), "unexpected argument '--policy'");
        assert_eq!(
            wrong(&["--policy=a", "--policy", "b"]),
            "--policy given twice"
        );
        assert!(matches!(
            parse(&args(&["--policy=a", "-h", "stray"]), &NAMES),
            Err(Usage::Help)
        ));
    }

    #[test]
    fn a_required_option() {
        let mut given = parse(&args(&["--listen=localhost"]), &NAMES).ok().unwrap();
        assert!(matches!(
            given.need("--policy"),
            Err(Usage::Wrong(why)) if why == "--policy is required"
        ));
        assert!(matches!(
            given.addr("--listen"),
            Err(Usage::Wrong(why)) if why == "--listen: 'localhost' is not <addr>:<port>"
        ));
        // A name the parser was not given has no value either.
        assert!(given.take("--key").is_none());
    }
}

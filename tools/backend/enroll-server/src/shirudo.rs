// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The one external command: the operator's shirudo binary, for attest
//! challenge and attest verify. The service does none of that
//! cryptography itself, so there is one implementation to audit.
//!
//! A run gets an explicit argument vector, never a shell, an empty
//! environment, a scratch directory of its own that leaves with it, and
//! a time limit. A semaphore bounds how many run at once.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

/// ATTEST_REPORT_MAX of util/attest.h is 8 KiB, and attest challenge
/// adds two lines to its report.
const STDOUT_MAX: u64 = 16 * 1024;

/// The longest report a record keeps.
pub const REPORT_MAX: usize = 8 * 1024;

pub struct Shirudo {
    program: PathBuf,
    slots: Arc<Semaphore>,
    timeout: Duration,
    runs: AtomicU64,
}

/// The right to run one command.
pub struct Slot(#[allow(dead_code)] OwnedSemaphorePermit);

#[derive(Debug)]
pub enum RunError {
    /// The command could not be started or its output not read.
    Io(std::io::Error),
    Timeout,
}

/// What a command left: its exit status, None when a signal ended it,
/// and its standard output. The output of attest challenge holds the
/// credential, so it is wiped when dropped and never logged.
pub struct Output {
    pub status: Option<i32>,
    pub stdout: Zeroizing<Vec<u8>>,
}

impl Shirudo {
    pub fn new(program: PathBuf, slots: u32, timeout: Duration) -> Shirudo {
        Shirudo {
            program,
            slots: Arc::new(Semaphore::new(slots as usize)),
            timeout,
            runs: AtomicU64::new(0),
        }
    }

    /// A slot when one is free. The caller answers 429 when none is: a
    /// queue here would let a flood hold connections open.
    pub fn try_slot(&self) -> Option<Slot> {
        self.slots.clone().try_acquire_owned().ok().map(Slot)
    }

    /// How many commands were started since the service started.
    pub fn runs(&self) -> u64 {
        self.runs.load(Ordering::Relaxed)
    }

    /// A scratch directory for one run, mode 0700, removed when dropped.
    pub fn scratch() -> std::io::Result<TempDir> {
        tempfile::Builder::new().prefix("enroll-server-").tempdir()
    }

    /// Runs the binary with `args` in `dir`.
    pub async fn run<S: AsRef<OsStr>>(
        &self,
        _slot: &Slot,
        dir: &Path,
        args: &[S],
    ) -> Result<Output, RunError> {
        self.runs.fetch_add(1, Ordering::Relaxed);
        let mut command = Command::new(&self.program);
        command
            .args(args)
            .current_dir(dir)
            // The service's environment may hold AWS credentials.
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        if let Some(path) = std::env::var_os("PATH") {
            command.env("PATH", path);
        }
        let mut child = command.spawn().map_err(RunError::Io)?;
        let pipe = child.stdout.take();
        let finish = async {
            let mut stdout = Zeroizing::new(Vec::new());
            if let Some(pipe) = pipe {
                // Read one byte past the cap, so that longer output is
                // seen and not cut into something that parses.
                pipe.take(STDOUT_MAX + 1).read_to_end(&mut stdout).await?;
            }
            let status = child.wait().await?;
            Ok::<_, std::io::Error>((status, stdout))
        };
        match tokio::time::timeout(self.timeout, finish).await {
            // Dropping the child kills it.
            Err(_) => Err(RunError::Timeout),
            Ok(Err(e)) => Err(RunError::Io(e)),
            Ok(Ok((_, stdout))) if stdout.len() as u64 > STDOUT_MAX => Err(RunError::Io(
                std::io::Error::other("the command printed more than a report"),
            )),
            Ok(Ok((status, stdout))) => Ok(Output {
                status: status.code(),
                stdout,
            }),
        }
    }
}

/// The credential in what attest challenge printed: the one line
/// `credential: ` and 64 lowercase hex digits. None when there is no
/// such line or more than one.
pub fn credential_line(stdout: &[u8]) -> Option<Zeroizing<String>> {
    let mut found = None;
    for line in stdout.split(|b| *b == b'\n') {
        let Some(value) = line.strip_prefix(b"credential: ") else {
            continue;
        };
        if found.is_some() {
            return None;
        }
        let value = std::str::from_utf8(value).ok()?;
        if !crate::hex::is_hex_of(value, 32) {
            return None;
        }
        found = Some(Zeroizing::new(value.to_string()));
    }
    found
}

/// A command's report as a record keeps it: text, at most REPORT_MAX
/// bytes.
pub fn report_of(stdout: &[u8]) -> String {
    let mut report = String::from_utf8_lossy(stdout).into_owned();
    if report.len() > REPORT_MAX {
        let mut end = REPORT_MAX;
        while !report.is_char_boundary(end) {
            end -= 1;
        }
        report.truncate(end);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_credential_line_of_attest_challenge() {
        let credential = "0f".repeat(32);
        let out = format!(
            "  OK    endorsement key: name matches its public area\nchallenge: challenge.json\ncredential: {credential}\n"
        );
        assert_eq!(
            credential_line(out.as_bytes()).unwrap().as_str(),
            credential
        );
        // Without the final newline too.
        assert_eq!(
            credential_line(out.trim_end().as_bytes()).unwrap().as_str(),
            credential
        );
    }

    #[test]
    fn output_without_one_well_formed_credential() {
        let credential = "0f".repeat(32);
        for bad in [
            String::new(),
            "verdict: fail\n".to_string(),
            format!("credential:{credential}\n"),
            format!(" credential: {credential}\n"),
            format!("credential: {}\n", &credential[..62]),
            format!("credential: {credential}00\n"),
            format!("credential: {}\n", credential.to_uppercase()),
            format!("credential: {credential} \n"),
            format!("credential: {credential}\r\n"),
            format!("credential: {credential}\ncredential: {credential}\n"),
            format!("credential: {credential}\ncredential: junk\n"),
        ] {
            assert!(credential_line(bad.as_bytes()).is_none(), "{bad:?}");
        }
        assert!(credential_line(b"credential: \xff\xfe\n").is_none());
    }

    #[test]
    fn a_report_is_bounded_text() {
        assert_eq!(report_of(b"verdict: fail\n"), "verdict: fail\n");
        let long = "\u{00e9}".repeat(REPORT_MAX);
        let report = report_of(long.as_bytes());
        assert!(report.len() <= REPORT_MAX);
        assert!(report.chars().all(|c| c == '\u{00e9}'));
        assert_eq!(report_of(b"a\xffb"), "a\u{fffd}b");
    }

    #[tokio::test]
    async fn a_run_reports_status_and_output() {
        let shirudo = Shirudo::new("/bin/sh".into(), 1, Duration::from_secs(10));
        let slot = shirudo.try_slot().unwrap();
        // One slot: a second command would wait, so it is refused.
        assert!(shirudo.try_slot().is_none());
        let dir = Shirudo::scratch().unwrap();
        let out = shirudo
            .run(
                &slot,
                dir.path(),
                &[
                    "-c",
                    "pwd; echo \"$#:${HOME:-unset}\"; exit 3",
                    "sh",
                    "a b",
                    "c",
                ],
            )
            .await
            .unwrap();
        assert_eq!(out.status, Some(3));
        let text = String::from_utf8(out.stdout.to_vec()).unwrap();
        let scratch = dir.path().canonicalize().unwrap();
        // It ran in the scratch directory, with its arguments unsplit
        // and without the service's environment.
        assert_eq!(text, format!("{}\n2:unset\n", scratch.display()));
        assert_eq!(shirudo.runs(), 1);
        drop(slot);
        assert!(shirudo.try_slot().is_some());
        let path = dir.path().to_path_buf();
        drop(dir);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn a_run_is_bounded_in_time_and_output() {
        let shirudo = Shirudo::new("/bin/sh".into(), 2, Duration::from_millis(200));
        let slot = shirudo.try_slot().unwrap();
        let dir = Shirudo::scratch().unwrap();
        let slow = shirudo.run(&slot, dir.path(), &["-c", "sleep 30"]).await;
        assert!(matches!(slow, Err(RunError::Timeout)));

        let shirudo = Shirudo::new("/bin/sh".into(), 2, Duration::from_secs(10));
        let slot = shirudo.try_slot().unwrap();
        let loud = shirudo
            .run(&slot, dir.path(), &["-c", "head -c 100000 /dev/zero"])
            .await;
        assert!(matches!(loud, Err(RunError::Io(_))));

        let missing = Shirudo::new("/nonexistent/shirudo".into(), 1, Duration::from_secs(1));
        let slot = missing.try_slot().unwrap();
        assert!(matches!(
            missing.run(&slot, dir.path(), &["x"]).await,
            Err(RunError::Io(_))
        ));
    }
}

// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The external commands. The first is the operator's shirudo binary:
//! the enrollment service runs attest challenge and attest verify with
//! it, and the upatch service bpm tree. A service does none of that
//! cryptography itself, so there is one implementation to audit. A
//! service that runs other programs, as the jobs of tools/backend/jobs,
//! names each to `run_program` and has them share the limits of one
//! setup.
//!
//! A run gets an explicit argument vector, never a shell, an
//! environment of PATH and what the service names, a scratch directory
//! of its own that leaves with it, and a time limit. A semaphore bounds
//! how many run at once.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::{Semaphore, SemaphorePermit};
use zeroize::Zeroizing;

/// How a service runs the binary.
pub struct Setup {
    pub program: PathBuf,
    /// How many commands may run at once.
    pub slots: u32,
    /// How long a command may take.
    pub timeout: Duration,
    /// What a command finds in its environment beside PATH.
    pub env: Vec<(OsString, OsString)>,
    /// How much of what a command writes to standard error is kept,
    /// for the service's log. With 0 the command has no standard
    /// error.
    pub stderr_max: usize,
    /// How the name of a scratch directory starts.
    pub scratch: &'static str,
}

pub struct Shirudo {
    setup: Setup,
    slots: Semaphore,
    runs: AtomicU64,
}

/// A scratch directory of [`Shirudo::scratch`]. Removing it walks the
/// directory, which blocks: dropped inside the runtime, it is removed
/// on a blocking thread, so a request handler that drops it does not
/// stall the other requests on its worker.
pub struct Scratch(Option<TempDir>);

impl Scratch {
    pub fn path(&self) -> &Path {
        self.0.as_ref().expect("only drop takes it").path()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let Some(dir) = self.0.take() else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(move || drop(dir))),
            Err(_) => drop(dir),
        }
    }
}

/// The right to run one command at a time, on the runner that gave it.
/// A run borrows the slot mutably, so that two commands cannot share
/// one, and runs on the slot's own runner, so that a slot cannot run
/// under another runner's limits.
pub struct Slot<'a> {
    shirudo: &'a Shirudo,
    _permit: SemaphorePermit<'a>,
}

#[derive(Debug)]
pub enum RunError {
    /// The command could not be started or its output not read.
    Io(std::io::Error),
    Timeout,
}

/// What a command left: its exit status, None when a signal ended it,
/// its standard output and the start of its standard error. The output
/// of attest challenge holds the credential, so it is wiped when
/// dropped and never logged.
pub struct Output {
    pub status: Option<i32>,
    pub stdout: Zeroizing<Vec<u8>>,
    /// At most `stderr_max` bytes, as text without control characters.
    pub stderr: String,
}

/// Reads a pipe to its end and keeps the first `max` bytes of it. The
/// rest is read and dropped, so that a command is never held up by a
/// reader that has enough.
async fn drained(pipe: Option<impl AsyncRead + Unpin>, max: usize) -> std::io::Result<Vec<u8>> {
    let mut kept = Vec::new();
    let Some(mut pipe) = pipe else {
        return Ok(kept);
    };
    let mut chunk = [0u8; 4096];
    loop {
        let n = pipe.read(&mut chunk).await?;
        if n == 0 {
            return Ok(kept);
        }
        let room = max - kept.len();
        kept.extend_from_slice(&chunk[..n.min(room)]);
    }
}

/// What a command said, for a log line: every control character is a
/// space, so that a line of output cannot pass for a line of the log.
fn said(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr)
        .trim_end()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

impl Shirudo {
    pub fn new(setup: Setup) -> Shirudo {
        Shirudo {
            slots: Semaphore::new(setup.slots as usize),
            setup,
            runs: AtomicU64::new(0),
        }
    }

    /// A slot when one is free. The caller answers 429 when none is: a
    /// queue here would let a flood hold connections open.
    pub fn try_slot(&self) -> Option<Slot<'_>> {
        let permit = self.slots.try_acquire().ok()?;
        Some(Slot {
            shirudo: self,
            _permit: permit,
        })
    }

    /// How many commands were started since the service started.
    pub fn runs(&self) -> u64 {
        self.runs.load(Ordering::Relaxed)
    }

    /// A scratch directory for one run, mode 0700, removed when dropped.
    /// Made on a blocking thread, as tempfile's calls block.
    pub async fn scratch(&self) -> std::io::Result<Scratch> {
        use std::os::unix::fs::PermissionsExt;

        let prefix = self.setup.scratch;
        tokio::task::spawn_blocking(move || {
            // Named: left to itself, tempfile makes a directory with what
            // the umask leaves of 0777.
            tempfile::Builder::new()
                .prefix(prefix)
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
        })
        .await
        .map_err(std::io::Error::other)?
        .map(|dir| Scratch(Some(dir)))
    }

    /// What a slot runs: a slot is how a caller reaches this.
    async fn run_program<S: AsRef<OsStr>>(
        &self,
        program: &Path,
        dir: &Path,
        args: &[S],
        stdout_max: u64,
    ) -> Result<Output, RunError> {
        self.runs.fetch_add(1, Ordering::Relaxed);
        let stderr_max = self.setup.stderr_max;
        let mut command = Command::new(program);
        command
            .args(args)
            .current_dir(dir)
            // The service's environment may hold AWS credentials.
            .env_clear()
            .envs(self.setup.env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(if stderr_max == 0 {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .kill_on_drop(true)
            // A group of its own, so that what the command starts can
            // be killed with it: shirudo-build runs clang and scripts,
            // and a job runs what it needs.
            .process_group(0);
        if let Some(path) = std::env::var_os("PATH") {
            command.env("PATH", path);
        }
        let mut child = command.spawn().map_err(RunError::Io)?;
        let (out, err) = (child.stdout.take(), child.stderr.take());
        let finish = async {
            let read_out = async {
                let mut stdout = Zeroizing::new(Vec::new());
                if let Some(pipe) = out {
                    // Read one byte past the cap, so that longer output
                    // is seen and not cut into something that parses.
                    pipe.take(stdout_max + 1).read_to_end(&mut stdout).await?;
                }
                Ok::<_, std::io::Error>(stdout)
            };
            // Both pipes at once: a command that fills one while the
            // other is being read would never end.
            let (stdout, stderr) = tokio::try_join!(read_out, drained(err, stderr_max))?;
            if stdout.len() as u64 > stdout_max {
                // The command may be writing still.
                return Err(std::io::Error::other(
                    "the command printed more than it may",
                ));
            }
            let status = child.wait().await?;
            Ok((status, stdout, stderr))
        };
        let finished = tokio::time::timeout(self.setup.timeout, finish).await;
        if !matches!(finished, Ok(Ok(_))) {
            kill_group(&child);
        }
        // Dropping the child kills it, if it still runs.
        drop(child);
        match finished {
            Err(_) => Err(RunError::Timeout),
            Ok(Err(e)) => Err(RunError::Io(e)),
            Ok(Ok((status, stdout, stderr))) => Ok(Output {
                status: status.code(),
                stdout,
                stderr: said(&stderr),
            }),
        }
    }
}

/// Kills the process group of a command that has not been waited for.
/// Until it is, its ID cannot name another process, nor its group
/// another group. A command that ends by itself leaves what it started
/// running.
fn kill_group(child: &tokio::process::Child) {
    let Some(pid) = child.id().and_then(|pid| libc::pid_t::try_from(pid).ok()) else {
        return;
    };
    // SAFETY: kill takes no pointer.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
}

impl Slot<'_> {
    /// Runs the binary with `args` in `dir`. A command that prints more
    /// than `stdout_max` bytes fails the run.
    pub async fn run<S: AsRef<OsStr>>(
        &mut self,
        dir: &Path,
        args: &[S],
        stdout_max: u64,
    ) -> Result<Output, RunError> {
        self.shirudo
            .run_program(&self.shirudo.setup.program, dir, args, stdout_max)
            .await
    }

    /// Runs `program` in place of the setup's, under the same slots,
    /// time limit and environment.
    pub async fn run_program<S: AsRef<OsStr>>(
        &mut self,
        program: &Path,
        dir: &Path,
        args: &[S],
        stdout_max: u64,
    ) -> Result<Output, RunError> {
        self.shirudo
            .run_program(program, dir, args, stdout_max)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(slots: u32, timeout: Duration) -> Shirudo {
        Shirudo::new(Setup {
            program: "/bin/sh".into(),
            slots,
            timeout,
            env: vec![("SHIRUDO_BUILD".into(), "/opt/shirudo-build".into())],
            stderr_max: 64,
            scratch: "shirudo-test-",
        })
    }

    #[tokio::test]
    async fn a_run_reports_status_and_output() {
        let shirudo = sh(1, Duration::from_secs(10));
        let mut slot = shirudo.try_slot().unwrap();
        // One slot: a second command would wait, so it is refused.
        assert!(shirudo.try_slot().is_none());
        let dir = shirudo.scratch().await.unwrap();
        let name = dir.path().file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("shirudo-test-"), "{name}");
        // Closed to every other user, whatever the umask.
        let mode = std::fs::metadata(dir.path()).unwrap().permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o700
        );
        let out = slot
            .run(
                dir.path(),
                &[
                    "-c",
                    "pwd; echo \"$#:${HOME:-unset}:$SHIRUDO_BUILD\"; echo why >&2; exit 3",
                    "sh",
                    "a b",
                    "c",
                ],
                1024,
            )
            .await
            .unwrap();
        assert_eq!(out.status, Some(3));
        let text = String::from_utf8(out.stdout.to_vec()).unwrap();
        let scratch = dir.path().canonicalize().unwrap();
        // It ran in the scratch directory, with its arguments unsplit,
        // without the service's environment and with what the setup
        // names.
        assert_eq!(
            text,
            format!("{}\n2:unset:/opt/shirudo-build\n", scratch.display())
        );
        assert_eq!(out.stderr, "why");
        assert_eq!(shirudo.runs(), 1);
        drop(slot);
        assert!(shirudo.try_slot().is_some());
        let path = dir.path().to_path_buf();
        drop(dir);
        // Removed on a blocking thread, so not at once.
        for _ in 0..100 {
            if !path.exists() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{} was not removed", path.display());
    }

    #[tokio::test]
    async fn a_run_is_bounded_in_time_and_output() {
        let shirudo = sh(2, Duration::from_millis(200));
        let mut slot = shirudo.try_slot().unwrap();
        let dir = shirudo.scratch().await.unwrap();
        let slow = slot.run(dir.path(), &["-c", "sleep 30"], 1024);
        assert!(matches!(slow.await, Err(RunError::Timeout)));

        let shirudo = sh(2, Duration::from_secs(10));
        let mut slot = shirudo.try_slot().unwrap();
        // The cap is the run's: what one command may print is too much
        // of another.
        let print = ["-c", "head -c 100000 /dev/zero"];
        let loud = slot.run(dir.path(), &print, 99_999);
        assert!(matches!(loud.await, Err(RunError::Io(_))));
        let fits = slot.run(dir.path(), &print, 100_000).await;
        assert_eq!(fits.unwrap().stdout.len(), 100_000);

        let missing = Shirudo::new(Setup {
            program: "/nonexistent/shirudo".into(),
            ..sh(1, Duration::from_secs(1)).setup
        });
        let mut slot = missing.try_slot().unwrap();
        assert!(matches!(
            slot.run(dir.path(), &["x"], 1024).await,
            Err(RunError::Io(_))
        ));
        // Another program runs under the slot and the limits of the
        // setup, whose own program is not started.
        let other = slot
            .run_program(
                Path::new("/bin/sh"),
                dir.path(),
                &["-c", "echo \"$SHIRUDO_BUILD\"; exit 5"],
                1024,
            )
            .await
            .unwrap();
        assert_eq!(other.status, Some(5));
        assert_eq!(other.stdout.as_slice(), b"/opt/shirudo-build\n");
        assert_eq!(missing.runs(), 2);
    }

    #[tokio::test]
    async fn a_timeout_kills_what_the_command_started() {
        let shirudo = sh(1, Duration::from_millis(500));
        let mut slot = shirudo.try_slot().unwrap();
        let dir = shirudo.scratch().await.unwrap();
        // The background sleep holds neither pipe, so only the kill of the
        // group ends it.
        let script = "sleep 30 </dev/null >/dev/null 2>&1 & echo $! >started; sleep 30";
        let slow = slot.run(dir.path(), &["-c", script], 1024).await;
        assert!(matches!(slow, Err(RunError::Timeout)));
        let pid = std::fs::read_to_string(dir.path().join("started")).unwrap();
        let stat = format!("/proc/{}/stat", pid.trim());
        // Killed, then reaped by whoever it was handed to.
        for _ in 0..200 {
            match std::fs::read_to_string(&stat) {
                Err(_) => return,
                Ok(text) if text.rsplit(") ").next().unwrap().starts_with('Z') => return,
                Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
        panic!("process {} still runs", pid.trim());
    }

    #[tokio::test]
    async fn standard_error_is_kept_in_part_and_read_whole() {
        let shirudo = sh(1, Duration::from_secs(10));
        let mut slot = shirudo.try_slot().unwrap();
        let dir = shirudo.scratch().await.unwrap();
        // More than a pipe holds on each side: the command ends only
        // when both are read. 64 bytes of the error are kept, and a
        // line break in them is no line break in a log.
        let script = "printf 'bpm tree append: refused\\nNo such file\\t\\033[1m' >&2; \
                      head -c 200000 /dev/zero | tr '\\0' e >&2; head -c 200000 /dev/zero";
        let out = slot
            .run(dir.path(), &["-c", script], 200_000)
            .await
            .unwrap();
        assert_eq!((out.status, out.stdout.len()), (Some(0), 200_000));
        assert_eq!(out.stderr.len(), 64);
        assert!(
            out.stderr
                .starts_with("bpm tree append: refused No such file  [1meee")
        );
        assert!(!out.stderr.chars().any(char::is_control));

        // With no room for it, a command has no standard error.
        let quiet = Shirudo::new(Setup {
            stderr_max: 0,
            ..sh(1, Duration::from_secs(10)).setup
        });
        let mut slot = quiet.try_slot().unwrap();
        let script = "echo out; echo err >&2 || echo closed";
        let out = slot.run(dir.path(), &["-c", script], 1024).await;
        let out = out.unwrap();
        assert_eq!(
            (out.stdout.as_slice(), out.stderr.as_str()),
            (&b"out\n"[..], "")
        );
    }
}

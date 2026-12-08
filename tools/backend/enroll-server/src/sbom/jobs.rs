// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The job the SBOM service runs on the store, jobs/sbom-put of
//! tools/backend. The service writes no object of the store itself: the
//! job holds the store's layout and its write-once rule, and an image
//! pipeline that runs it by hand gets the same store.
//!
//! The job gets its values as separate arguments, never through a
//! shell, and each of them has been held to its form before. The
//! service tells the job's refusals apart by its exit status, which the
//! job's header gives, and never by what it printed.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use tokio::io::AsyncWriteExt;

use super::names::Key;
use crate::shirudo::{Output, RunError, Shirudo, Slot};

/// What a job prints is one line that names the image.
const STDOUT_MAX: u64 = 4096;
/// The name a put gives the SBOM in its scratch directory.
const SBOM_FILE: &str = "sbom.cdx.json";

/// How a run of a job ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Status 0: the store holds the image.
    Done,
    /// Status 3: the store holds the image with another SBOM.
    Another,
    /// Status 4: the job refuses the tenant, the key, the build time or
    /// the SBOM. With what it said.
    Refused(String),
    /// Status 5: shirudo.tenant_tokens does not name the
    /// tenant.
    UnknownTenant,
    /// Any other status, a signal, a time limit or a job that could not
    /// be started. With what there is to log.
    Failed(String),
}

pub struct Jobs {
    runner: Shirudo,
    put: PathBuf,
    store: String,
}

/// The arguments of a job that name the image: the store, the tenant
/// and the key, the root only when the image has one.
fn image_args(store: &str, tenant: &str, key: &Key) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "--store",
        store,
        "--tenant",
        tenant,
        "--image-id",
        &key.image_id,
        "--image-version",
        &key.image_version,
    ]
    .iter()
    .map(OsString::from)
    .collect();
    if !key.image_root.is_empty() {
        args.push("--image-root".into());
        args.push((&key.image_root).into());
    }
    args
}

fn outcome(run: Result<Output, RunError>) -> Outcome {
    match run {
        Ok(output) => match output.status {
            Some(0) => Outcome::Done,
            Some(3) => Outcome::Another,
            Some(4) => Outcome::Refused(output.stderr),
            Some(5) => Outcome::UnknownTenant,
            Some(status) => Outcome::Failed(format!("status {status}: {}", output.stderr)),
            None => Outcome::Failed(format!("ended by a signal: {}", output.stderr)),
        },
        Err(RunError::Timeout) => Outcome::Failed("timed out".into()),
        Err(RunError::Io(e)) => Outcome::Failed(format!("cannot run: {e}")),
    }
}

impl Jobs {
    /// The job of `jobs_dir` on `store`, run under the slots, the time
    /// limit and the environment of `runner`.
    pub fn new(runner: Shirudo, jobs_dir: &Path, store: &str) -> Jobs {
        Jobs {
            runner,
            put: jobs_dir.join("sbom-put"),
            store: store.to_string(),
        }
    }

    /// The programs the service runs, for a check at start.
    pub fn programs(&self) -> [&Path; 1] {
        [&self.put]
    }

    /// The right to run one job, when fewer than the policy allows are
    /// running.
    pub fn try_slot(&self) -> Option<Slot> {
        self.runner.try_slot()
    }

    /// How many jobs were started since the service started.
    pub fn runs(&self) -> u64 {
        self.runner.runs()
    }

    /// Stores an SBOM for a tenant's image with jobs/sbom-put. The
    /// bytes go to a file only the service's user reads, in a directory
    /// that leaves with the run.
    pub async fn put(
        &self,
        slot: &Slot,
        tenant: &str,
        key: &Key,
        built_at: &str,
        sbom: &[u8],
    ) -> Outcome {
        let scratch = match self.runner.scratch() {
            Ok(scratch) => scratch,
            Err(e) => return Outcome::Failed(format!("cannot make a directory: {e}")),
        };
        let file = scratch.path().join(SBOM_FILE);
        let written = async {
            let mut options = tokio::fs::OpenOptions::new();
            options.write(true).create_new(true).mode(0o600);
            let mut out = options.open(&file).await?;
            out.write_all(sbom).await?;
            out.flush().await
        };
        if let Err(e) = written.await {
            return Outcome::Failed(format!("cannot write the SBOM: {e}"));
        }
        let mut args = image_args(&self.store, tenant, key);
        args.push("--built-at".into());
        args.push(built_at.into());
        args.push(file.into_os_string());
        let run = self
            .runner
            .run_program(slot, &self.put, scratch.path(), &args, STDOUT_MAX);
        outcome(run.await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c";

    fn texts(args: &[OsString]) -> Vec<&str> {
        args.iter().map(|arg| arg.to_str().unwrap()).collect()
    }

    #[test]
    fn a_job_is_told_its_image_in_arguments() {
        let key = Key::new("fleet-os", "2026.11.1", ROOT).unwrap();
        assert_eq!(
            texts(&image_args("s3://b/p", "acme", &key)),
            [
                "--store",
                "s3://b/p",
                "--tenant",
                "acme",
                "--image-id",
                "fleet-os",
                "--image-version",
                "2026.11.1",
                "--image-root",
                ROOT
            ]
        );
        // An image built without verity names no root.
        let bare = Key::new("fleet-os", "2026.11.1", "").unwrap();
        let args = image_args("file:///s", "acme", &bare);
        assert_eq!(args.len(), 8);
        assert!(!texts(&args).contains(&"--image-root"));
    }

    fn output(status: Option<i32>) -> Result<Output, RunError> {
        Ok(Output {
            status,
            stdout: Vec::new().into(),
            stderr: "why".into(),
        })
    }

    #[test]
    fn an_exit_status_names_the_outcome() {
        assert_eq!(outcome(output(Some(0))), Outcome::Done);
        assert_eq!(outcome(output(Some(3))), Outcome::Another);
        assert_eq!(outcome(output(Some(4))), Outcome::Refused("why".into()));
        assert_eq!(outcome(output(Some(5))), Outcome::UnknownTenant);
        for status in [1, 2, 6, 126, 127] {
            let failed = outcome(output(Some(status)));
            assert_eq!(failed, Outcome::Failed(format!("status {status}: why")));
        }
        assert!(matches!(outcome(output(None)), Outcome::Failed(_)));
        assert_eq!(
            outcome(Err(RunError::Timeout)),
            Outcome::Failed("timed out".into())
        );
    }
}

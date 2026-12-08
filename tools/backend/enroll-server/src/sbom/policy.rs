// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The SBOM service's policy file: its limits, whose tokens it takes,
//! the SBOM store and where the jobs that write the store are. It is
//! strict JSON. A key the service does not know refuses the file, so a
//! misspelled restriction is never read as no restriction.

use serde::Deserialize;

use super::proto::{LIST_FINDINGS_MAX, LIST_IMAGES_MAX, SBOM_BYTES_MAX};
use crate::tree::policy::Tokens;
use crate::tree::strict;

/// A policy file is a few hundred bytes.
pub const POLICY_MAX: usize = 64 * 1024;
/// The longest store URL or jobs directory.
pub const PATH_MAX: usize = 1024;
/// The most jobs a policy may let run at once.
pub const JOBS_MAX: u32 = 32;

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default, deserialize_with = "strict::object")]
    pub limits: Limits,
    #[serde(deserialize_with = "strict::object")]
    pub tokens: Tokens,
    /// The SBOM store jobs/sbom-put writes and jobs/sbom-scan reads:
    /// `file://<directory>` or `s3://<bucket>[/<prefix>]`.
    pub store: String,
    /// The directory that holds jobs/sbom-put and jobs/sbom-delete with
    /// what they read beside them.
    pub jobs_dir: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Requests one source address may make at once.
    #[serde(default = "default_budget")]
    pub per_ip_burst: u32,
    /// Requests one source address regains each minute.
    #[serde(default = "default_budget")]
    pub per_ip_per_minute: u32,
    /// How long one run of a job may take: a put reads the SBOM and
    /// writes it to the store.
    #[serde(default = "default_timeout")]
    pub command_timeout_s: u64,
    /// The jobs that run at once.
    #[serde(default = "default_jobs")]
    pub jobs: u32,
    /// The largest SBOM a put may carry, in bytes.
    #[serde(default = "default_sbom")]
    pub sbom_bytes: usize,
    /// The images one answer to a list holds, at most LIST_IMAGES_MAX.
    #[serde(default = "default_images")]
    pub list_images: usize,
    /// The findings one answer to a list holds, at most
    /// LIST_FINDINGS_MAX.
    #[serde(default = "default_findings")]
    pub list_findings: usize,
}

/// Only operators and image pipelines call, one put per image built.
fn default_budget() -> u32 {
    600
}

fn default_timeout() -> u64 {
    120
}

fn default_jobs() -> u32 {
    4
}

/// The CycloneDX SBOM of a distribution's image is a few megabytes.
fn default_sbom() -> usize {
    16 * 1024 * 1024
}

fn default_images() -> usize {
    LIST_IMAGES_MAX
}

fn default_findings() -> usize {
    LIST_FINDINGS_MAX
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            per_ip_burst: default_budget(),
            per_ip_per_minute: default_budget(),
            command_timeout_s: default_timeout(),
            jobs: default_jobs(),
            sbom_bytes: default_sbom(),
            list_images: default_images(),
            list_findings: default_findings(),
        }
    }
}

/// Text a job takes as one argument: no control character, and bounded.
fn is_argument(s: &str) -> bool {
    !s.is_empty() && s.len() <= PATH_MAX && !s.chars().any(char::is_control)
}

/// A store as the jobs take one: `file://` and an absolute directory,
/// or `s3://` and a bucket with an optional prefix.
pub fn is_store(s: &str) -> bool {
    if !is_argument(s) {
        return false;
    }
    if let Some(directory) = s.strip_prefix("file://") {
        return directory.starts_with('/');
    }
    match s.strip_prefix("s3://") {
        Some(bucket) => !bucket.is_empty() && !bucket.starts_with('/'),
        None => false,
    }
}

impl Policy {
    /// Reads and checks a policy file's bytes.
    pub fn parse(bytes: &[u8]) -> Result<Policy, String> {
        if bytes.len() > POLICY_MAX {
            return Err(format!("larger than {POLICY_MAX} bytes"));
        }
        let policy: Policy = strict::from_slice(bytes).map_err(|e| e.to_string())?;
        policy.check()?;
        Ok(policy)
    }

    fn check(&self) -> Result<(), String> {
        let limits = &self.limits;
        if limits.per_ip_burst == 0 || limits.per_ip_per_minute == 0 {
            return Err("limits.per_ip_burst and limits.per_ip_per_minute are at least 1".into());
        }
        if !(1..=900).contains(&limits.command_timeout_s) {
            return Err("limits.command_timeout_s is not from 1 to 900".into());
        }
        if !(1..=JOBS_MAX).contains(&limits.jobs) {
            return Err(format!("limits.jobs is not from 1 to {JOBS_MAX}"));
        }
        if !(1..=SBOM_BYTES_MAX).contains(&limits.sbom_bytes) {
            return Err(format!(
                "limits.sbom_bytes is not from 1 to {SBOM_BYTES_MAX}"
            ));
        }
        if !(1..=LIST_IMAGES_MAX).contains(&limits.list_images) {
            return Err(format!(
                "limits.list_images is not from 1 to {LIST_IMAGES_MAX}"
            ));
        }
        if !(1..=LIST_FINDINGS_MAX).contains(&limits.list_findings) {
            return Err(format!(
                "limits.list_findings is not from 1 to {LIST_FINDINGS_MAX}"
            ));
        }
        self.tokens.check()?;
        if !is_store(&self.store) {
            return Err("store is neither file://<absolute directory> nor s3://<bucket>".into());
        }
        if !self.jobs_dir.starts_with('/') || !is_argument(&self.jobs_dir) {
            return Err("jobs_dir is not an absolute path".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r#"{"limits": {"per_ip_burst": 600, "per_ip_per_minute": 600,
            "command_timeout_s": 120, "jobs": 4, "sbom_bytes": 16777216,
            "list_images": 256, "list_findings": 1024},
 "tokens": {"issuer": "https://issuer.example", "audience": "shirudo-sbom",
            "keys_file": "/etc/sbom/keys.json", "max_lifetime_s": 3600, "leeway_s": 60},
 "store": "s3://fleet-sboms/prod",
 "jobs_dir": "/usr/lib/shirudo/backend/jobs"}"#;

    fn refused(doc: &str) -> String {
        Policy::parse(doc.as_bytes()).expect_err(doc)
    }

    fn with(from: &str, to: &str) -> String {
        assert!(DOC.contains(from), "{from}");
        DOC.replacen(from, to, 1)
    }

    #[test]
    fn the_documented_policy_parses() {
        let policy = Policy::parse(DOC.as_bytes()).unwrap();
        assert_eq!(policy.limits, Limits::default());
        assert_eq!(policy.tokens.audience, "shirudo-sbom");
        assert_eq!(
            policy.tokens.keys_file.as_deref(),
            Some("/etc/sbom/keys.json")
        );
        assert_eq!(policy.store, "s3://fleet-sboms/prod");
        assert_eq!(policy.jobs_dir, "/usr/lib/shirudo/backend/jobs");
    }

    #[test]
    fn what_is_left_out_takes_its_default() {
        let least = r#"{"tokens": {"issuer": "i", "audience": "a", "keys_file": "/k"},
                        "store": "file:///var/lib/sboms", "jobs_dir": "/jobs"}"#;
        let policy = Policy::parse(least.as_bytes()).unwrap();
        assert_eq!(policy.limits, Limits::default());
        assert_eq!(
            (policy.limits.per_ip_burst, policy.limits.per_ip_per_minute),
            (600, 600)
        );
        assert_eq!(
            (policy.limits.command_timeout_s, policy.limits.jobs),
            (120, 4)
        );
        assert_eq!(policy.limits.sbom_bytes, 16 * 1024 * 1024);
        assert_eq!(
            (policy.limits.list_images, policy.limits.list_findings),
            (256, 1024)
        );
        assert_eq!(
            (policy.tokens.max_lifetime_s, policy.tokens.leeway_s),
            (3600, 60)
        );
        assert!(refused("{}").contains("tokens"));
        assert!(refused(&with(r#" "store": "s3://fleet-sboms/prod","#, "")).contains("store"));
        let no_jobs = with(
            r#"prod",
 "jobs_dir": "/usr/lib/shirudo/backend/jobs""#,
            r#"prod""#,
        );
        assert!(refused(&no_jobs).contains("jobs_dir"));
    }

    #[test]
    fn an_unknown_key_refuses_the_file() {
        assert!(refused(&with(r#""jobs": 4"#, r#""slots": 4"#)).contains("slots"));
        assert!(refused(&with(r#""store":"#, r#""bucket":"#)).contains("bucket"));
        assert!(refused(&with(r#""leeway_s": 60"#, r#""leeway": 60"#)).contains("leeway"));
        let scan = with(r#""jobs_dir":"#, r#""scan": true, "jobs_dir":"#);
        assert!(refused(&scan).contains("scan"));
    }

    #[test]
    fn a_key_given_twice_refuses_the_file() {
        for (from, to) in [
            (r#""jobs": 4"#, r#""jobs": 4, "jobs": 8"#),
            (
                r#""audience": "shirudo-sbom""#,
                r#""audience": "shirudo-sbom", "audience": "other""#,
            ),
            (
                r#""store": "s3://fleet-sboms/prod""#,
                r#""store": "s3://fleet-sboms/prod", "store": "s3://other""#,
            ),
        ] {
            assert!(refused(&with(from, to)).contains("duplicate"), "{to}");
        }
    }

    #[test]
    fn values_are_checked() {
        for (from, to) in [
            (r#""per_ip_burst": 600"#, r#""per_ip_burst": 0"#),
            (r#""per_ip_per_minute": 600"#, r#""per_ip_per_minute": 0"#),
            (r#""command_timeout_s": 120"#, r#""command_timeout_s": 0"#),
            (r#""command_timeout_s": 120"#, r#""command_timeout_s": 901"#),
            (r#""jobs": 4"#, r#""jobs": 0"#),
            (r#""jobs": 4"#, r#""jobs": 33"#),
            (r#""jobs": 4"#, r#""jobs": "4""#),
            (r#""sbom_bytes": 16777216"#, r#""sbom_bytes": 0"#),
            (r#""sbom_bytes": 16777216"#, r#""sbom_bytes": 67108865"#),
            (r#""sbom_bytes": 16777216"#, r#""sbom_bytes": -1"#),
            (r#""list_images": 256"#, r#""list_images": 0"#),
            (r#""list_images": 256"#, r#""list_images": 257"#),
            (r#""list_findings": 1024"#, r#""list_findings": 0"#),
            (r#""list_findings": 1024"#, r#""list_findings": 1025"#),
            (r#""shirudo-sbom""#, r#""""#),
            (r#""/etc/sbom/keys.json""#, r#""keys.json""#),
            (r#""s3://fleet-sboms/prod""#, r#""""#),
            (r#""s3://fleet-sboms/prod""#, r#""s3://""#),
            (r#""s3://fleet-sboms/prod""#, r#""s3:///prod""#),
            (r#""s3://fleet-sboms/prod""#, r#""file://""#),
            (r#""s3://fleet-sboms/prod""#, r#""file://sboms""#),
            (r#""s3://fleet-sboms/prod""#, r#""/var/lib/sboms""#),
            (
                r#""s3://fleet-sboms/prod""#,
                r#""https://example.com/sboms""#,
            ),
            (r#""s3://fleet-sboms/prod""#, r#""s3://fleet\nsboms""#),
            (r#""s3://fleet-sboms/prod""#, r#"null"#),
            (r#""/usr/lib/shirudo/backend/jobs""#, r#""jobs""#),
            (r#""/usr/lib/shirudo/backend/jobs""#, r#""""#),
            (r#""/usr/lib/shirudo/backend/jobs""#, r#""/jobs\u0000""#),
            (r#""/usr/lib/shirudo/backend/jobs""#, r#"["/jobs"]"#),
        ] {
            refused(&with(from, to));
        }
        let long = format!("\"s3://{}\"", "b".repeat(PATH_MAX));
        refused(&with(r#""s3://fleet-sboms/prod""#, &long));
        // The bounds themselves pass.
        for (from, to) in [
            (r#""command_timeout_s": 120"#, r#""command_timeout_s": 900"#),
            (r#""jobs": 4"#, r#""jobs": 32"#),
            (r#""jobs": 4"#, r#""jobs": 1"#),
            (r#""sbom_bytes": 16777216"#, r#""sbom_bytes": 67108864"#),
            (r#""sbom_bytes": 16777216"#, r#""sbom_bytes": 1"#),
            (r#""list_images": 256"#, r#""list_images": 1"#),
            (r#""list_findings": 1024"#, r#""list_findings": 1"#),
            (r#""s3://fleet-sboms/prod""#, r#""s3://fleet-sboms""#),
            (r#""s3://fleet-sboms/prod""#, r#""file:///var/lib/sboms""#),
        ] {
            assert!(Policy::parse(with(from, to).as_bytes()).is_ok(), "{to}");
        }
        // Not JSON, trailing bytes, over the cap.
        refused("{");
        refused(&format!("{DOC} x"));
        refused(&format!("{DOC}{}", " ".repeat(POLICY_MAX)));
    }
}

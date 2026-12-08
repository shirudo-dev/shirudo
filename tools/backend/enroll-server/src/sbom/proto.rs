// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The messages of the SBOM service, which
//! Documentation/reference/formats/sbom-service.rst describes. A call
//! names its image in the path and its options in the query string, and
//! the one body the service takes is an SBOM, which it hands to
//! jobs/sbom-put as it is: the service parses no JSON it is sent, and
//! this module is what it writes back and how it reads a query string.

use serde::{Deserialize, Serialize};

use super::names::{self, FindingPlace, Key};
use crate::operator::limit_of;

pub const IMAGE_SCHEMA: &str = "shirudo.sbom.image/1";
pub const IMAGES_SCHEMA: &str = "shirudo.sbom.images/1";
pub const FINDINGS_SCHEMA: &str = "shirudo.sbom.findings/1";

/// The images of one list reply, at most. The rest follows `next`.
pub const LIST_IMAGES_MAX: usize = 256;
/// The findings of one list reply, at most, before those that share the
/// last one's `vuln_id` and `package`. At 1 KiB a row, which Trivy's
/// rows stay far under, a reply fits what the ClickHouse client reads.
pub const LIST_FINDINGS_MAX: usize = 1024;
/// The largest SBOM a policy may allow.
pub const SBOM_BYTES_MAX: usize = 64 * 1024 * 1024;

/// The state of an image, as shirudo.sbom_images names it.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Ok,
    Missing,
    HashMismatch,
    ParseError,
    UnsupportedFormat,
    /// Stored by the service, and read by no scan yet.
    Pending,
}

/// An image as shirudo.sbom_images has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub key: Key,
    pub sbom_format: String,
    /// Empty unless the state is ok or pending.
    pub sbom_sha256: String,
    /// Seconds since the epoch.
    pub built_at: u64,
    pub state: State,
    /// Seconds since the epoch, 0 for an image no scan has read.
    pub scanned_at: u64,
    pub db_version: String,
}

/// An image in a reply: alone with its schema, in a list without.
#[derive(Debug, Serialize)]
pub struct ImageDoc<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<&'static str>,
    pub image_id: &'a str,
    pub image_version: &'a str,
    pub image_root: &'a str,
    pub sbom_format: &'a str,
    pub sbom_sha256: &'a str,
    pub built_at: u64,
    pub state: State,
    pub scanned_at: u64,
    pub db_version: &'a str,
}

impl Image {
    pub fn doc(&self, schema: Option<&'static str>) -> ImageDoc<'_> {
        ImageDoc {
            schema,
            image_id: &self.key.image_id,
            image_version: &self.key.image_version,
            image_root: &self.key.image_root,
            sbom_format: &self.sbom_format,
            sbom_sha256: &self.sbom_sha256,
            built_at: self.built_at,
            state: self.state,
            scanned_at: self.scanned_at,
            db_version: &self.db_version,
        }
    }
}

/// A list of images. `next` is the place to ask for the rest after, and
/// is there only when the list was cut.
#[derive(Debug, Serialize)]
pub struct ImagesDoc<'a> {
    pub schema: &'static str,
    pub images: Vec<ImageDoc<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// One finding of a scan, a row of shirudo.sbom_vulns.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Finding {
    pub vuln_id: String,
    pub package: String,
    pub installed: String,
    /// Empty while no fixed version exists.
    pub fixed: String,
    pub severity: String,
}

/// The findings of an image's newest scan, with what the image's row
/// says of that scan.
#[derive(Debug, Serialize)]
pub struct FindingsDoc<'a> {
    pub schema: &'static str,
    pub image_id: &'a str,
    pub image_version: &'a str,
    pub image_root: &'a str,
    pub state: State,
    pub scanned_at: u64,
    pub findings: &'a [Finding],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// What the query string of a call gave, each key at most once.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Asked<'a> {
    pub root: Option<&'a str>,
    pub built_at: Option<u64>,
    pub after: Option<&'a str>,
    pub limit: Option<usize>,
}

/// The keys a call's query string may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Takes {
    pub root: bool,
    pub built_at: bool,
    pub list: bool,
}

/// Reads a query string of `key=value` pairs joined by `&`: `root`,
/// `built_at`, `after` and `limit`, those the call takes, each once.
/// Any other key, a key without `=` and a value out of form refuse the
/// call. The place of `after` is the caller's to read.
pub fn asked(query: Option<&str>, takes: Takes) -> Option<Asked<'_>> {
    let mut asked = Asked::default();
    for pair in query.into_iter().flat_map(|query| query.split('&')) {
        match pair.split_once('=')? {
            ("root", root) if takes.root && asked.root.is_none() => {
                if !names::is_root(root) {
                    return None;
                }
                asked.root = Some(root);
            }
            ("built_at", time) if takes.built_at && asked.built_at.is_none() => {
                asked.built_at = Some(names::built_at(time)?);
            }
            ("after", place) if takes.list && asked.after.is_none() => asked.after = Some(place),
            ("limit", count) if takes.list && asked.limit.is_none() => {
                asked.limit = Some(limit_of(count)?);
            }
            _ => return None,
        }
    }
    Some(asked)
}

/// The image a list of images goes on after, the default key when the
/// query string names none: every image sorts after it.
pub fn after_image(after: Option<&str>) -> Option<Key> {
    after.map_or(Some(Key::default()), Key::parse)
}

/// The finding a list of findings goes on after, the default place
/// when the query string names none.
pub fn after_finding(after: Option<&str>) -> Option<FindingPlace> {
    after.map_or(Some(FindingPlace::default()), FindingPlace::parse)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c";
    const PUT: Takes = Takes {
        root: true,
        built_at: true,
        list: false,
    };
    const ONE: Takes = Takes {
        root: true,
        built_at: false,
        list: false,
    };
    const IMAGES: Takes = Takes {
        root: false,
        built_at: false,
        list: true,
    };
    const FINDINGS: Takes = Takes {
        root: true,
        built_at: false,
        list: true,
    };

    fn image() -> Image {
        Image {
            key: Key::new("fleet-os", "2026.11.1", ROOT).unwrap(),
            sbom_format: "cyclonedx-json".into(),
            sbom_sha256: "5b".repeat(32),
            built_at: 1_793_606_400,
            state: State::Pending,
            scanned_at: 0,
            db_version: String::new(),
        }
    }

    #[test]
    fn an_image_is_written_as_documented() {
        let text = serde_json::to_string(&image().doc(Some(IMAGE_SCHEMA))).unwrap();
        assert_eq!(
            text,
            format!(
                r#"{{"schema":"shirudo.sbom.image/1","image_id":"fleet-os","image_version":"2026.11.1","image_root":"{ROOT}","sbom_format":"cyclonedx-json","sbom_sha256":"{}","built_at":1793606400,"state":"pending","scanned_at":0,"db_version":""}}"#,
                "5b".repeat(32)
            )
        );
        let image = image();
        let list = ImagesDoc {
            schema: IMAGES_SCHEMA,
            images: vec![image.doc(None)],
            next: Some(image.key.place()),
        };
        let text = serde_json::to_string(&list).unwrap();
        assert!(text.starts_with(r#"{"schema":"shirudo.sbom.images/1","images":[{"image_id":"#));
        assert!(text.ends_with(&format!(r#""next":"fleet-os/2026.11.1/{ROOT}"}}"#)));
        let last = ImagesDoc {
            schema: IMAGES_SCHEMA,
            images: Vec::new(),
            next: None,
        };
        assert_eq!(
            serde_json::to_string(&last).unwrap(),
            r#"{"schema":"shirudo.sbom.images/1","images":[]}"#
        );
    }

    #[test]
    fn every_state_has_its_name() {
        for (state, name) in [
            (State::Ok, "ok"),
            (State::Missing, "missing"),
            (State::HashMismatch, "hash_mismatch"),
            (State::ParseError, "parse_error"),
            (State::UnsupportedFormat, "unsupported_format"),
            (State::Pending, "pending"),
        ] {
            let quoted = format!("\"{name}\"");
            assert_eq!(serde_json::to_string(&state).unwrap(), quoted);
            assert_eq!(serde_json::from_str::<State>(&quoted).unwrap(), state);
        }
        assert!(serde_json::from_str::<State>("\"scanning\"").is_err());
    }

    #[test]
    fn findings_are_written_as_documented() {
        let image = image();
        let findings = vec![Finding {
            vuln_id: "CVE-2026-0001".into(),
            package: "openssl".into(),
            installed: "3.5.1-1".into(),
            fixed: String::new(),
            severity: "HIGH".into(),
        }];
        let doc = FindingsDoc {
            schema: FINDINGS_SCHEMA,
            image_id: &image.key.image_id,
            image_version: &image.key.image_version,
            image_root: "",
            state: State::Ok,
            scanned_at: 1_800_000_000,
            findings: &findings,
            next: None,
        };
        assert_eq!(
            serde_json::to_string(&doc).unwrap(),
            concat!(
                r#"{"schema":"shirudo.sbom.findings/1","image_id":"fleet-os","image_version":"2026.11.1","#,
                r#""image_root":"","state":"ok","scanned_at":1800000000,"findings":[{"vuln_id":"CVE-2026-0001","#,
                r#""package":"openssl","installed":"3.5.1-1","fixed":"","severity":"HIGH"}]}"#
            )
        );
    }

    #[test]
    fn what_a_query_string_gives() {
        assert_eq!(asked(None, PUT), Some(Asked::default()));
        let root = format!("root={ROOT}");
        assert_eq!(asked(Some(&root), ONE).unwrap().root, Some(ROOT));
        let both = format!("built_at=2026-11-02T08:00:00Z&root={ROOT}");
        let put = asked(Some(&both), PUT).unwrap();
        assert_eq!((put.root, put.built_at), (Some(ROOT), Some(1_793_606_400)));
        let list = asked(Some("after=a/b/-&limit=5"), IMAGES).unwrap();
        assert_eq!((list.after, list.limit), (Some("a/b/-"), Some(5)));
        let findings = format!("limit=9999&{root}&after=CVE-1/openssl");
        let list = asked(Some(&findings), FINDINGS).unwrap();
        assert_eq!(
            (list.root, list.after, list.limit),
            (Some(ROOT), Some("CVE-1/openssl"), Some(9999))
        );
        // A key the call does not take, a key twice and a value out of
        // form.
        assert_eq!(asked(Some(&both), ONE), None);
        assert_eq!(asked(Some(&root), IMAGES), None);
        assert_eq!(asked(Some("after=a/b/-"), ONE), None);
        assert_eq!(asked(Some("limit=5"), PUT), None);
        for bad in [
            "",
            "root",
            "root=",
            "root=-",
            "root=abc",
            &format!("{root}&{root}"),
            &format!("{root}&"),
            &format!("ROOT={ROOT}"),
            &format!("root={}", ROOT.to_uppercase()),
            "built_at=",
            "built_at=2026-11-02",
            "built_at=2026-11-02T08:00:00Z&built_at=2026-11-02T08:00:00Z",
            "scan=1",
            "tenant=acme",
        ] {
            assert_eq!(asked(Some(bad), PUT), None, "{bad}");
        }
        for bad in [
            "limit=0",
            "limit=05",
            "limit=10000",
            "limit=5&limit=5",
            "after=a&after=b",
        ] {
            assert_eq!(asked(Some(bad), FINDINGS), None, "{bad}");
        }
    }

    #[test]
    fn where_a_list_goes_on() {
        assert_eq!(after_image(None), Some(Key::default()));
        assert_eq!(
            after_image(Some("fleet-os/2026.11.1/-")),
            Key::new("fleet-os", "2026.11.1", "")
        );
        assert_eq!(after_image(Some("fleet-os")), None);
        assert_eq!(after_image(Some("")), None);
        assert_eq!(after_finding(None), Some(FindingPlace::default()));
        assert_eq!(
            after_finding(Some("CVE-1/openssl")).unwrap().package,
            "openssl"
        );
        assert_eq!(after_finding(Some("CVE-1")), None);
    }
}

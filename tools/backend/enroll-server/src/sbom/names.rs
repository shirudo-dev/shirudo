// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The form of every name and value a call of the SBOM service
//! carries. An image's key is held to what jobs/sbom-rows.py takes, so
//! that the service never starts a job with a key the job would refuse,
//! and never names a directory of the store a job would not have
//! written.

use std::fmt::Write as _;

/// The longest image id or version, as SEGMENT of jobs/sbom-rows.py.
pub const SEGMENT_MAX: usize = 255;
/// The longest `vuln_id` or `package` a list of findings goes on
/// after. Trivy's are far shorter.
pub const FINDING_NAME_MAX: usize = 1024;

/// An image id or an image version: 1 to 255 of `[A-Za-z0-9._~+-]`
/// that do not start with a dot.
pub fn is_segment(s: &str) -> bool {
    (1..=SEGMENT_MAX).contains(&s.len())
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'-'))
}

/// A dm-verity root: 64 lowercase hex digits.
pub fn is_root(s: &str) -> bool {
    crate::hex::is_hex_of(s, 32)
}

/// The SHA-256 of an SBOM: 64 lowercase hex digits.
pub fn is_sha256(s: &str) -> bool {
    crate::hex::is_hex_of(s, 32)
}

/// Which image a call is about: its id, its version and its root, empty
/// for an image built without verity.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Key {
    pub image_id: String,
    pub image_version: String,
    pub image_root: String,
}

impl Key {
    /// The key of an id, a version and a root in their form.
    pub fn new(image_id: &str, image_version: &str, image_root: &str) -> Option<Key> {
        let formed = is_segment(image_id)
            && is_segment(image_version)
            && (image_root.is_empty() || is_root(image_root));
        formed.then(|| Key {
            image_id: image_id.to_string(),
            image_version: image_version.to_string(),
            image_root: image_root.to_string(),
        })
    }

    /// The root as a path and a place name it: `-` for none.
    pub fn root_or_dash(&self) -> &str {
        if self.image_root.is_empty() {
            "-"
        } else {
            &self.image_root
        }
    }

    /// The image as the log names it and as a list of images goes on
    /// after it: `<image_id>/<image_version>/<image_root or ->`, which
    /// is its path in the store under its tenant.
    pub fn place(&self) -> String {
        format!(
            "{}/{}/{}",
            self.image_id,
            self.image_version,
            self.root_or_dash()
        )
    }

    /// Reads a place back. Every part is sent as it is: none holds a
    /// byte a query string has to encode.
    pub fn parse(place: &str) -> Option<Key> {
        let mut parts = place.split('/');
        let (id, version, root) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        match root {
            // An image without a root is written with a dash.
            "" => None,
            "-" => Key::new(id, version, ""),
            root => Key::new(id, version, root),
        }
    }
}

fn days_from_civil(year: u64, month: u64, day: u64) -> u64 {
    // The days from 1970-01-01 to a date from 1970 on, in the proleptic
    // Gregorian calendar, with the year starting in March so that the
    // leap day is its last.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year / 400;
    let year_of_era = year - era * 400;
    let shifted = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn days_in(year: u64, month: u64) -> u64 {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// A build time, `YYYY-MM-DDThh:mm:ssZ` in UTC, as seconds since the
/// epoch: a date that exists, from 1970 to what a ClickHouse DateTime
/// holds, as epoch() of jobs/sbom-rows.py takes it.
pub fn built_at(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.len() != 20 {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<u64> {
        let digits = &bytes[from..to];
        digits
            .iter()
            .all(u8::is_ascii_digit)
            .then(|| digits.iter().fold(0, |n, b| n * 10 + u64::from(b - b'0')))
    };
    let marks = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if marks.iter().any(|(at, mark)| bytes[*at] != *mark) || bytes[19] != b'Z' {
        return None;
    }
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if year < 1970 || !(1..=12).contains(&month) || !(1..=days_in(year, month)).contains(&day) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let seconds = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    (seconds <= u64::from(u32::MAX)).then_some(seconds)
}

/// Seconds since the epoch as the build time jobs/sbom-put takes, for
/// a time `built_at` reads back.
pub fn built_at_text(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // The inverse of days_from_civil.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = if march_month < 10 {
        march_month + 3
    } else {
        march_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// Percent-encodes every byte but the unreserved ones, as a value goes
/// into a query string.
pub fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Reads a percent-encoded value: text without a control character.
/// A `%` that two hex digits do not follow refuses the value.
pub fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let hex = value.get(at + 1..at + 3)?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    let text = String::from_utf8(out).ok()?;
    (!text.chars().any(char::is_control)).then_some(text)
}

/// The finding a list of findings goes on after: the pair the list is
/// ordered by.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FindingPlace {
    pub vuln_id: String,
    pub package: String,
}

impl FindingPlace {
    /// The place as a reply gives it in `next` and a call sends it back
    /// in `after`: `<vuln_id>/<package>`, each percent-encoded, so that
    /// the first `/` parts them whatever a package's name holds.
    pub fn place(vuln_id: &str, package: &str) -> String {
        format!("{}/{}", percent_encode(vuln_id), percent_encode(package))
    }

    /// Reads a place back. The package may hold `/` as it is.
    pub fn parse(place: &str) -> Option<FindingPlace> {
        let (vuln_id, package) = place.split_once('/')?;
        let (vuln_id, package) = (percent_decode(vuln_id)?, percent_decode(package)?);
        let sized = |s: &str| (1..=FINDING_NAME_MAX).contains(&s.len());
        (sized(&vuln_id) && sized(&package)).then_some(FindingPlace { vuln_id, package })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c";

    #[test]
    fn segments() {
        for good in [
            "fleet-os",
            "2026.11.1",
            "a",
            "A_b~c+d-e.f",
            "_x",
            "-x",
            "~",
            &"s".repeat(255),
        ] {
            assert!(is_segment(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "a b",
            "a%2Fb",
            "a:b",
            "a\n",
            "fl\u{00e9}et",
            "a\0",
            &"s".repeat(256),
        ] {
            assert!(!is_segment(bad), "{bad:?}");
        }
    }

    #[test]
    fn roots() {
        assert!(is_root(ROOT));
        for bad in [
            "",
            "-",
            &ROOT[..62],
            &ROOT.to_uppercase(),
            &format!("{ROOT}00"),
            &ROOT.replace('a', "g"),
        ] {
            assert!(!is_root(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_key_and_its_place() {
        let key = Key::new("fleet-os", "2026.11.1", ROOT).unwrap();
        assert_eq!(key.place(), format!("fleet-os/2026.11.1/{ROOT}"));
        assert_eq!(Key::parse(&key.place()), Some(key));
        let bare = Key::new("fleet-os", "2026.11.1", "").unwrap();
        assert_eq!(bare.place(), "fleet-os/2026.11.1/-");
        assert_eq!(bare.root_or_dash(), "-");
        assert_eq!(Key::parse("fleet-os/2026.11.1/-"), Some(bare));
        assert_eq!(Key::new(".fleet", "1", ""), None);
        assert_eq!(Key::new("fleet", "a/b", ""), None);
        assert_eq!(Key::new("fleet", "1", "-"), None);
        assert_eq!(Key::new("fleet", "1", "abc"), None);
        for bad in [
            "",
            "fleet-os",
            "fleet-os/1",
            "fleet-os/1/",
            "fleet-os/1/-/",
            "fleet-os/1/-/x",
            "fleet-os//-",
            "/1/-",
            "../1/-",
            "fleet-os/1/abc",
            "fleet-os/1/%2D",
        ] {
            assert_eq!(Key::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn build_times() {
        assert_eq!(built_at("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(built_at("2026-11-02T08:00:00Z"), Some(1_793_606_400));
        assert_eq!(built_at("2000-02-29T23:59:59Z"), Some(951_868_799));
        assert_eq!(built_at("2024-02-29T00:00:00Z"), Some(1_709_164_800));
        // The last second a DateTime holds.
        assert_eq!(built_at("2106-02-07T06:28:15Z"), Some(u64::from(u32::MAX)));
        for bad in [
            "",
            "2026-11-02",
            "2026-11-02T08:00:00",
            "2026-11-02T08:00:00z",
            "2026-11-02 08:00:00Z",
            "2026-11-02T08:00:00+0",
            "2026-11-02T08:00:00.0Z",
            "2026-13-02T08:00:00Z",
            "2026-00-02T08:00:00Z",
            "2026-11-31T08:00:00Z",
            "2026-11-00T08:00:00Z",
            "2026-02-29T08:00:00Z",
            "2100-02-29T08:00:00Z",
            "2026-11-02T24:00:00Z",
            "2026-11-02T08:60:00Z",
            "2026-11-02T08:00:60Z",
            "1969-12-31T23:59:59Z",
            "2106-02-07T06:28:16Z",
            "9999-12-31T23:59:59Z",
            "+026-11-02T08:00:00Z",
            "2026-11-02T08:00:0\u{00e9}",
        ] {
            assert_eq!(built_at(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_build_time_reads_back() {
        for seconds in [
            0,
            1,
            86_399,
            86_400,
            951_782_400,
            951_868_799,
            951_868_800,
            1_709_164_800,
            1_793_606_400,
            1_800_000_000,
            4_107_542_399,
            u64::from(u32::MAX),
        ] {
            let text = built_at_text(seconds);
            assert_eq!(built_at(&text), Some(seconds), "{text}");
        }
        assert_eq!(built_at_text(0), "1970-01-01T00:00:00Z");
        assert_eq!(built_at_text(1_793_606_400), "2026-11-02T08:00:00Z");
        assert_eq!(built_at_text(951_868_799), "2000-02-29T23:59:59Z");
        assert_eq!(built_at_text(4_107_542_399), "2100-02-28T23:59:59Z");
        assert_eq!(built_at_text(4_107_542_400), "2100-03-01T00:00:00Z");
        // Every day of four centuries' worth of leap rules.
        let mut day = 0;
        while day < 49_710 {
            let seconds = day * 86_400 + 43_200;
            assert_eq!(built_at(&built_at_text(seconds)), Some(seconds));
            day += 1;
        }
    }

    #[test]
    fn percent_encoding() {
        assert_eq!(percent_encode("CVE-2026-0001"), "CVE-2026-0001");
        assert_eq!(
            percent_encode("github.com/a b&c=d%\u{00e9}"),
            "github.com%2Fa%20b%26c%3Dd%25%C3%A9"
        );
        for text in ["", "a", "github.com/a b&c=d%\u{00e9}", "+~._-"] {
            assert_eq!(percent_decode(&percent_encode(text)).as_deref(), Some(text));
        }
        assert_eq!(percent_decode("a%2fb").as_deref(), Some("a/b"));
        assert_eq!(percent_decode("a+b").as_deref(), Some("a+b"));
        for bad in ["%", "%2", "a%zz", "%+1", "%0A", "%00", "%ff", "%C3", "a%"] {
            assert_eq!(percent_decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn where_a_list_of_findings_goes_on() {
        let place = FindingPlace::place("CVE-2026-0001", "github.com/x/y");
        assert_eq!(place, "CVE-2026-0001/github.com%2Fx%2Fy");
        let read = FindingPlace::parse(&place).unwrap();
        assert_eq!(
            (read.vuln_id.as_str(), read.package.as_str()),
            ("CVE-2026-0001", "github.com/x/y")
        );
        // A package's own slashes may come as they are.
        assert_eq!(
            FindingPlace::parse("CVE-2026-0001/github.com/x/y"),
            Some(read)
        );
        let odd = FindingPlace::place("a/b", "c d");
        assert_eq!(odd, "a%2Fb/c%20d");
        let read = FindingPlace::parse(&odd).unwrap();
        assert_eq!(
            (read.vuln_id.as_str(), read.package.as_str()),
            ("a/b", "c d")
        );
        let long = "v".repeat(FINDING_NAME_MAX);
        assert!(FindingPlace::parse(&format!("{long}/p")).is_some());
        for bad in [
            "",
            "CVE-2026-0001",
            "/openssl",
            "CVE-2026-0001/",
            "CVE%/openssl",
            "CVE/open%0Assl",
            &format!("{long}v/p"),
            &format!("v/{long}p"),
        ] {
            assert_eq!(FindingPlace::parse(bad), None, "{bad}");
        }
    }
}

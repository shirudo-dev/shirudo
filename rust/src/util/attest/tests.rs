// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::*;

#[test]
fn pcrs_are_a_list_up_to_23() {
    assert_eq!(parse_pcrs(b"0"), Ok(1));
    assert_eq!(parse_pcrs(b"0,9,23"), Ok(1 | 1 << 9 | 1 << 23));
    assert_eq!(parse_pcrs(b"9,9"), Ok(1 << 9));
    assert_eq!(parse_pcrs(b"00000000000000000023,0"), Ok(1 << 23 | 1));
    assert_eq!(parse_pcrs(b"00000000000000000024"), Err(-EINVAL));
    for bad in [
        &b""[..],
        b"24",
        b"1,,2",
        b",1",
        b"1,",
        b"1,2,",
        b"1 ",
        b"+1",
        b"0x1",
    ] {
        assert_eq!(parse_pcrs(bad), Err(-EINVAL), "{bad:?}");
    }
}

#[test]
fn pcr_value_is_a_pcr_and_an_equals() {
    assert_eq!(parse_pcr_value(b"15=ab"), Ok((15, &b"ab"[..])));
    assert_eq!(parse_pcr_value(b"0="), Ok((0, &b""[..])));
    for bad in [&b"24=ab"[..], b"=ab", b"15", b"1 5=ab"] {
        assert_eq!(parse_pcr_value(bad), Err(-EINVAL), "{bad:?}");
    }
}

const D64: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn snapshot() -> &'static [u8] {
    include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testing/fuzz/corpus/attest/snapshot"
    ))
}

/// The same evidence with a TPM's endorsement key on RSA-2048.
fn snapshot_rsa() -> &'static [u8] {
    include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testing/fuzz/corpus/attest/snapshot-rsa"
    ))
}

const ON_P384: &[u8] = b"  OK    endorsement key: on P-384\n";
const NOTED_RSA: &[u8] =
    b"  NOTE  endorsement key: on RSA-2048, not on P-384 (--require-p384-ek)\n";
const FAILED_RSA: &[u8] = b"  FAIL  endorsement key: on RSA-2048, not on P-384\n";

/// What a verifier expects of the evidence seeds, and nothing else: the
/// nonce both were collected for.
fn expect_seed() -> AttestExpect {
    let mut nonce = vec![0u8; 32];
    crate::util::hex::decode(
        b"16d6049c2b417417b78cef381abb1051dd243a5e5e8fd5dc2125698f066b228a",
        &mut nonce,
    )
    .unwrap();
    AttestExpect {
        nonce,
        ..AttestExpect::default()
    }
}

/// verify() of `doc` against `expect`, and its report.
fn verified(doc: &[u8], expect: &AttestExpect) -> (Result<(), c_int>, Vec<u8>) {
    let mut report = Report::new(64 * 1024);
    let ret = verify(doc, expect, &mut report);
    (ret, report.text().to_vec())
}

fn has(report: &[u8], line: &[u8]) -> bool {
    crate::text::contains(report, line)
}

#[test]
#[cfg_attr(miri, ignore = "OpenSSL verification is foreign code")]
fn verify_passes_an_endorsement_key_on_p384() {
    let mut expect = expect_seed();
    let (ret, report) = verified(snapshot(), &expect);
    assert_eq!(ret, Ok(()), "{}", String::from_utf8_lossy(&report));
    assert!(has(&report, ON_P384));

    expect.require_p384_ek = true;
    let (ret, report) = verified(snapshot(), &expect);
    assert_eq!(ret, Ok(()));
    assert!(has(&report, ON_P384));
    assert!(!has(&report, b"not on P-384"));
}

/// The key on RSA-2048 has a 34-byte name.
#[test]
#[cfg_attr(miri, ignore = "OpenSSL verification is foreign code")]
fn verify_notes_an_endorsement_key_on_rsa_or_fails_on_request() {
    let doc = snapshot_rsa();
    let mut expect = expect_seed();
    let (ret, report) = verified(doc, &expect);
    assert_eq!(ret, Ok(()), "{}", String::from_utf8_lossy(&report));
    assert!(has(&report, NOTED_RSA));
    assert!(!has(&report, FAILED_RSA));

    expect.require_p384_ek = true;
    let (ret, report) = verified(doc, &expect);
    assert_eq!(ret, Err(-EKEYREJECTED));
    assert!(has(&report, FAILED_RSA));
    assert!(!has(&report, NOTED_RSA));

    expect.require_p384_ek = false;
    let ek = doc.windows(6).position(|w| w == b"\"ek\":{").unwrap();
    let key = b"\"name\":\"";
    let at = ek + doc[ek..].windows(key.len()).position(|w| w == key).unwrap() + key.len();
    let end = at + doc[at..].iter().position(|&c| c == b'"').unwrap();
    let mut room = [0u8; EK_NAME_LEN];
    let name = parse_ek_name(&doc[at..end], &mut room).unwrap().to_vec();
    assert_eq!(name.len(), NAME_LEN);
    expect.ek_name = Some(name.clone());
    let (ret, report) = verified(doc, &expect);
    assert_eq!(ret, Ok(()));
    assert!(has(&report, b"  OK    endorsement key: the pinned key\n"));

    // The same bytes as the start of a longer name are another key's.
    expect.ek_name = Some([&name[..], &[0; EK_NAME_LEN - NAME_LEN]].concat());
    let (ret, report) = verified(doc, &expect);
    assert_eq!(ret, Err(-EKEYREJECTED));
    assert!(has(&report, b"  FAIL  endorsement key: the pinned key\n"));
}

/// Evidence without an endorsement key shows none on P-384.
#[test]
#[cfg_attr(miri, ignore = "OpenSSL verification is foreign code")]
fn verify_wants_an_endorsement_key_once_p384_is_required() {
    let full = snapshot();
    let ek = full.windows(6).position(|w| w == b"\"ek\":{").unwrap();
    let end = ek + full[ek..].windows(2).position(|w| w == b"},").unwrap() + 2;
    let doc = [&full[..ek], &full[end..]].concat();
    let mut expect = expect_seed();

    let (ret, report) = verified(&doc, &expect);
    assert_eq!(ret, Ok(()), "{}", String::from_utf8_lossy(&report));
    assert!(has(
        &report,
        b"  NOTE  no endorsement key in the evidence\n"
    ));
    expect.require_p384_ek = true;
    let (ret, report) = verified(&doc, &expect);
    assert_eq!(ret, Err(-EKEYREJECTED));
    assert!(has(
        &report,
        b"  FAIL  no endorsement key in the evidence\n"
    ));
}

/// parse_name_digest() of `spec`: the name and the digest, or the error.
fn name_digest(spec: &str) -> Result<(Vec<u8>, [u8; 32]), c_int> {
    parse_name_digest(spec.as_bytes()).map(|(name, digest)| (name.to_vec(), digest))
}

#[test]
fn name_digest_is_a_name_and_64_digits() {
    let (name, digest) = name_digest(&format!("fix={D64}")).unwrap();
    assert_eq!((name.as_slice(), digest[1]), (&b"fix"[..], 0x11));
    assert_eq!(name_digest(&format!("a:b={D64}")).unwrap().0, b"a:b");
    for bad in [
        format!("={D64}"),
        format!("fix{D64}"),
        format!("fix={D64}0"),
        format!("fix=={D64}"),
    ] {
        assert_eq!(name_digest(&bad), Err(-EINVAL), "{bad}");
    }
    let longest = "n".repeat(UPATCH_NAME_MAX);
    assert_eq!(
        name_digest(&format!("{longest}={D64}")).unwrap().0.len(),
        UPATCH_NAME_MAX
    );
    assert_eq!(name_digest(&format!("{longest}n={D64}")), Err(-EINVAL));
}

#[test]
fn name_digest_passes_the_first_equals_suffix_to_decoder() {
    let mut spec = b"name=tail=part".to_vec();
    spec.resize(5 + 64, b'0');
    let mut called = false;
    let parsed = parse_name_digest_with(&spec, |hex, digest| {
        called = true;
        assert_eq!(hex, &spec[5..]);
        assert_eq!(&hex[..9], b"tail=part");
        assert_eq!(digest.len(), 32);
        digest.fill(0x5a);
        Ok(())
    });
    assert!(called);
    assert_eq!(parsed, Ok((&spec[..4], [0x5a; 32])));
    assert_eq!(
        parse_name_digest_with(&spec, |_, _| Err(-EINVAL)),
        Err(-EINVAL)
    );
    assert_eq!(
        parse_name_digest_with(&spec, |_, _| Err(-EIO)),
        Err(-EINVAL)
    );
}

#[test]
fn name_digest_wrong_hex_length_never_calls_decoder() {
    for len in [0, 63, 65] {
        let mut spec = b"name=".to_vec();
        spec.extend_from_slice(&vec![b'0'; len]);
        assert_eq!(
            parse_name_digest_with(&spec, |_, _| panic!("wrong length reached decoder")),
            Err(-EINVAL),
            "hex length {len}"
        );
    }
}

#[test]
fn report_lines_are_a_tag_the_text_and_a_line_feed() {
    let mut rep = Report::new(64);

    rep.check(true, b"abc");
    rep.check(false, b"def");
    rep.note(b"ghi");
    assert_eq!(rep.text(), b"  OK    abc\n  FAIL  def\n  NOTE  ghi\n");
    assert_eq!(rep.failed, 1);
}

#[test]
fn report_is_bounded_as_the_c_buffer_was() {
    // A text that does not fit with a line feed and NUL is left out.
    let mut rep = Report::new(24);
    rep.check(false, b"x");
    rep.note(b"too long a text");
    assert_eq!(rep.text(), b"  FAIL  x\n  NOTE  \n");
    // No line once a tag, line feed and NUL would not fit, though the
    // failure still counts.
    rep.check(false, b"y");
    assert_eq!(rep.text(), b"  FAIL  x\n  NOTE  \n");
    assert_eq!(rep.failed, 2);

    // The final line ends with a line feed even at the cap.
    let mut rep = Report::new(12);
    rep.check(true, b"abc");
    rep.note(b"d");
    assert_eq!(rep.text(), b"  OK    \n");

    let mut rep = Report::new(0);
    rep.check(true, b"abc");
    assert_eq!(rep.text(), b"");
}

#[test]
fn every_bounded_report_line_ends_with_a_line_feed() {
    for cap in 0..=128 {
        let mut rep = Report::new(cap);
        rep.check(true, b"a moderately long check");
        rep.note(b"a second line");
        rep.check(false, b"one more check");
        assert!(rep.text().len() < cap || cap == 0, "cap={cap}");
        assert!(
            rep.text().is_empty() || rep.text().ends_with(b"\n"),
            "cap={cap}"
        );
        assert_eq!(rep.failed, 1);
    }
}

#[test]
fn record_without_own_digest_is_rejected() {
    let valid = format!(
        r#"{{"nonce":"","pcr_mask":1,"pcrs":[],"ak":{{}},"quote":{{"attest":"00","signature":"00"}},"register":{{"attest":"00","signature":"00","after_attest":"00","after_signature":"00"}},"eventlog":[{{"type":"other","digest":"{D64}"}}]}}"#
    );
    let missing = format!(
        r#"{{"nonce":"","pcr_mask":1,"pcrs":[],"ak":{{}},"quote":{{"attest":"00","signature":"00"}},"register":{{"attest":"00","signature":"00","after_attest":"00","after_signature":"00"}},"eventlog":[{{"type":"other","digest":"{D64}"}},{{"type":"other"}}]}}"#
    );
    assert!(parse_evidence(&mut Parse::new(), valid.as_bytes()).is_ok());
    assert_eq!(
        parse_evidence(&mut Parse::new(), missing.as_bytes()),
        Err(-EINVAL)
    );
}

#[test]
fn record_without_digest_is_refused() {
    let evidence = snapshot();
    let load = b"\"type\":\"upatch_load\"";
    let digest_key = b"\"digest\":\"";
    let load_at = evidence
        .windows(load.len())
        .position(|part| part == load)
        .expect("snapshot has an upatch load");
    let digest_at = evidence[..load_at]
        .windows(digest_key.len())
        .rposition(|part| part == digest_key)
        .expect("snapshot has a preceding digest");
    let end = digest_at + digest_key.len() + 64 + 2;
    assert_eq!(&evidence[end - 2..end], b"\",");
    let mut missing = evidence.to_vec();
    missing.drain(digest_at..end);

    let expect = AttestExpect {
        nonce: (1..=16).collect(),
        ..AttestExpect::default()
    };
    let mut rep = Report::new(64 * 1024);
    assert_eq!(verify(&missing, &expect, &mut rep), Err(-EINVAL));
}

#[test]
fn config_collection_keeps_pcr_history_across_restart_but_refuses_old_nvpcr_record() {
    use crate::util::config_measure::CONFIG_NVPCR_INDEX;

    let mut config = Evidence::default();
    config.present = true;
    config.reset_count = 7;
    config.restart_count = 3;
    config.pcr = 15;
    config.value = [0x42; 32];
    let mut quote = TpmAttest::zeroed();
    quote.reset_count = 7;
    quote.restart_count = 4;
    let mut values = [[0u8; 32]; 24];
    values[15] = config.value;

    assert!(quote_matches_config(&config, &quote, &values, false));
    quote.reset_count = 8;
    assert!(!quote_matches_config(&config, &quote, &values, false));
    quote.reset_count = 7;

    config.pcr = CONFIG_NVPCR_INDEX;
    assert!(quote_matches_config(&config, &quote, &values, true));
    let bytes = config.value;
    let mut certified = TpmAttest::zeroed();
    certified.reset_count = 7;
    certified.restart_count = 4;
    certified.nv_data = bytes.as_ptr();
    certified.nv_len = 32;
    assert!(!nvpcr_matches_config(&config, &certified, &bytes));
    certified.restart_count = 3;
    assert!(nvpcr_matches_config(&config, &certified, &bytes));
    certified.reset_count = 8;
    assert!(!nvpcr_matches_config(&config, &certified, &bytes));
}

#[test]
fn config_nvpcr_replay_input_needs_the_listed_name_and_full_value() {
    let name = [0x53; NAME_LEN];
    let mut signed = Signed {
        bytes: vec![0x42; 32],
        attest: TpmAttest::zeroed(),
        checked: true,
    };
    signed.attest.ty = ST_ATTEST_NV;
    signed.attest.index_name = name;
    signed.attest.index_name_len = NAME_LEN;
    signed.attest.nv_data = signed.bytes.as_ptr();
    signed.attest.nv_len = 32;
    assert_eq!(certified_nvpcr_value(&signed, &name), Some([0x42; 32]));
    assert_eq!(certified_nvpcr_value(&signed, &[0x54; NAME_LEN]), None);

    signed.attest.offset = 1;
    assert_eq!(certified_nvpcr_value(&signed, &name), None);
    signed.attest.offset = 0;
    signed.attest.nv_len = 33;
    assert_eq!(certified_nvpcr_value(&signed, &name), None);
    signed.attest.nv_len = 32;
    signed.attest.ty = ST_ATTEST_QUOTE;
    assert_eq!(certified_nvpcr_value(&signed, &name), None);
    signed.attest.ty = ST_ATTEST_NV;
    signed.checked = false;
    assert_eq!(certified_nvpcr_value(&signed, &name), None);
}

#[test]
fn config_nvpcr_evidence_requires_all_certification_fields() {
    let base =
        br#"{"nonce":"","pcr_mask":1,"pcrs":[],"ak":{},"quote":{"attest":"00","signature":"00"},"register":{"attest":"00","signature":"00","after_attest":"00","after_signature":"00"},"eventlog":[]}"#;
    let incomplete = br#"{"nonce":"","pcr_mask":1,"pcrs":[],"ak":{},"quote":{"attest":"00","signature":"00"},"register":{"attest":"00","signature":"00","after_attest":"00","after_signature":"00"},"eventlog":[],"config_nvpcr":{"name":"00","attest":"00"}}"#;
    let complete = br#"{"nonce":"","pcr_mask":1,"pcrs":[],"ak":{},"quote":{"attest":"00","signature":"00"},"register":{"attest":"00","signature":"00","after_attest":"00","after_signature":"00"},"eventlog":[],"config_nvpcr":{"name":"00","attest":"00","signature":"00","after_attest":"00","after_signature":"00"}}"#;

    assert_eq!(
        parse_evidence(&mut Parse::new(), base),
        Ok((false, false, false))
    );
    assert_eq!(parse_evidence(&mut Parse::new(), incomplete), Err(-EINVAL));
    assert_eq!(
        parse_evidence(&mut Parse::new(), complete),
        Ok((false, false, true))
    );
}

#[test]
#[cfg_attr(miri, ignore = "OpenSSL hashing is foreign code")]
fn quote_nonce_commits_to_both_opening_signatures() {
    let first = b"register signature";
    let second = b"config signature";
    let mut hashes = [0u8; 64];
    hashes[..32].copy_from_slice(&sha256(first).unwrap());
    hashes[32..].copy_from_slice(&sha256(second).unwrap());

    assert_eq!(snapshot_quote_nonce(first, Some(second)), sha256(&hashes));
    hashes[32..].fill(0);
    assert_eq!(snapshot_quote_nonce(first, None), sha256(&hashes));
    assert_eq!(snapshot_quote_nonce(first, Some(b"")), sha256(&hashes));
    assert_ne!(
        snapshot_quote_nonce(first, Some(second)),
        snapshot_quote_nonce(first, None)
    );
}

#[test]
fn closing_certification_requires_same_index_and_value() {
    let first = [0x42u8; 32];
    let second = [0x43u8; 32];
    let mut a = TpmAttest::zeroed();
    a.ty = ST_ATTEST_NV;
    a.index_name = [0x53; NAME_LEN];
    a.index_name_len = NAME_LEN;
    a.nv_data = first.as_ptr();
    a.nv_len = 32;
    let mut b = TpmAttest::zeroed();
    b.ty = ST_ATTEST_NV;
    b.index_name = a.index_name;
    b.index_name_len = NAME_LEN;
    b.nv_data = first.as_ptr();
    b.nv_len = 32;

    assert!(same_nv(&a, &first, &b, &first));
    b.nv_data = second.as_ptr();
    assert!(!same_nv(&a, &first, &b, &second));
    b.nv_data = first.as_ptr();
    b.index_name[0] ^= 1;
    assert!(!same_nv(&a, &first, &b, &first));
    b.index_name = a.index_name;
    b.restart_count += 1;
    assert!(!same_nv(&a, &first, &b, &first));
}

#[test]
fn evidence_requires_the_closing_register_certification() {
    let complete = br#"{"nonce":"","pcr_mask":1,"pcrs":[],"ak":{},"quote":{"attest":"00","signature":"00"},"register":{"attest":"00","signature":"00","after_attest":"00","after_signature":"00"},"eventlog":[]}"#;
    let missing = br#"{"nonce":"","pcr_mask":1,"pcrs":[],"ak":{},"quote":{"attest":"00","signature":"00"},"register":{"attest":"00","signature":"00","after_attest":"00"},"eventlog":[]}"#;
    assert!(parse_evidence(&mut Parse::new(), complete).is_ok());
    assert_eq!(parse_evidence(&mut Parse::new(), missing), Err(-EINVAL));
}

#[test]
#[cfg_attr(miri, ignore = "OpenSSL hashing is foreign code")]
fn malformed_closing_certification_stops_after_its_failure_line() {
    let evidence = snapshot();
    let key = b"\"after_attest\":\"";
    let start = evidence
        .windows(key.len())
        .position(|part| part == key)
        .expect("snapshot has a closing certification")
        + key.len();
    let end = start
        + evidence[start..]
            .iter()
            .position(|&byte| byte == b'"')
            .expect("closing certification has an end");
    let mut malformed = evidence.to_vec();
    malformed.splice(start..end, b"00".iter().copied());

    let expect = AttestExpect {
        nonce: (1..=16).collect(),
        ..AttestExpect::default()
    };
    let mut report = Report::new(64 * 1024);
    assert_eq!(verify(&malformed, &expect, &mut report), Err(-EKEYREJECTED));
    assert!(
        report
            .text()
            .ends_with(b"  FAIL  register after quote: attestation structure unparseable\n")
    );
}

#[test]
#[cfg_attr(miri, ignore = "OpenSSL hashing is foreign code")]
fn genuine_snapshot_verifies_and_report_lines_end_cleanly() {
    let evidence = snapshot();
    let expect = AttestExpect {
        nonce: (1..=16).collect(),
        ..AttestExpect::default()
    };
    let mut full = Report::new(64 * 1024);
    assert_eq!(verify(evidence, &expect, &mut full), Err(-EKEYREJECTED));
    assert_eq!(full.failed, 1, "{}", String::from_utf8_lossy(full.text()));
    let whole = full.text();
    let len = whole.len();
    assert!(len > 0 && whole.ends_with(b"\n"));

    // Each call verifies the P-384 quote again, which is slow under a
    // sanitizer. The lines that fit change only where one ends, so take
    // the sizes either side of each line's end, and every 13th size
    // between them.
    let near_line_end = |cap: usize| (1..=3).any(|back| cap >= back && whole[cap - back] == b'\n');
    for cap in (1..=len).filter(|&cap| cap % 13 == 1 || near_line_end(cap)) {
        let mut report = Report::new(cap);
        assert_eq!(verify(evidence, &expect, &mut report), Err(-EKEYREJECTED));
        assert!(report.text().len() < cap);
        assert!(report.text().is_empty() || report.text().ends_with(b"\n"));
    }
}

/// attest challenge on `doc`: whether it made one, and its report.
fn challenge(doc: &[u8], require_p384_ek: bool) -> (Result<(), c_int>, Vec<u8>) {
    let pol = AttestChallengePolicy {
        trust_presented: true,
        require_p384_ek,
        ..AttestChallengePolicy::default()
    };
    let mut report = Report::new(64 * 1024);
    let ret = challenge_make(doc, &pol, &mut report).map(|_| ());
    (ret, report.text().to_vec())
}

#[test]
#[cfg_attr(miri, ignore = "OpenSSL key agreement is foreign code")]
fn challenge_notes_an_endorsement_key_on_rsa_or_refuses_on_request() {
    for require in [false, true] {
        let (ret, report) = challenge(snapshot(), require);
        assert_eq!(ret, Ok(()), "{}", String::from_utf8_lossy(&report));
        assert!(has(&report, ON_P384));
    }
    let (ret, report) = challenge(snapshot_rsa(), false);
    assert_eq!(ret, Ok(()), "{}", String::from_utf8_lossy(&report));
    assert!(has(&report, NOTED_RSA));
    let (ret, report) = challenge(snapshot_rsa(), true);
    assert_eq!(ret, Err(-EKEYREJECTED));
    assert!(has(&report, FAILED_RSA));
    assert!(!has(&report, NOTED_RSA));
}

#[test]
fn an_endorsement_key_name_is_34_or_50_bytes() {
    let mut room = [0u8; EK_NAME_LEN];
    let hex = [b'a'; 2 * EK_NAME_LEN + 2];

    assert_eq!(
        parse_ek_name(&hex[..2 * NAME_LEN], &mut room).map(<[u8]>::len),
        Ok(NAME_LEN)
    );
    assert_eq!(
        parse_ek_name(&hex[..2 * EK_NAME_LEN], &mut room).map(<[u8]>::len),
        Ok(EK_NAME_LEN)
    );
    for len in [
        2 * EK_NAME_LEN + 2,
        2 * EK_NAME_LEN - 2,
        2 * NAME_LEN + 2,
        2 * NAME_LEN - 1,
        0,
    ] {
        assert_eq!(parse_ek_name(&hex[..len], &mut room), Err(-EINVAL), "{len}");
    }
    let mut bad = hex;
    bad[0] = b'g';
    assert_eq!(parse_ek_name(&bad[..2 * NAME_LEN], &mut room), Err(-EINVAL));
}

/// What attest challenge writes, attest --challenge on the target reads.
#[test]
#[cfg_attr(miri, ignore = "OpenSSL key agreement is foreign code")]
fn a_challenge_reads_back_as_the_target_takes_it() {
    let pol = AttestChallengePolicy {
        trust_presented: true,
        ..AttestChallengePolicy::default()
    };
    let mut report = Report::new(64 * 1024);
    let made = challenge_make(snapshot(), &pol, &mut report)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(report.text())));
    let dir = crate::testutil::TempDir::new();

    std::fs::write(dir.join("challenge.json"), &made.document).unwrap();
    let challenge = challenge_read(&dir.cpath("challenge.json")).unwrap();
    assert!(!challenge.ek_rsa);
    assert_eq!(challenge.ek_name.len(), EK_NAME_LEN);
    assert_eq!(challenge.blob.len(), ID_OBJECT_SHA384_LEN);
    assert_eq!(challenge.secret.len(), 4 + 2 * P384_BYTES);
}

/// challenge_read() on a challenge for the endorsement key of type `ty`
/// with a name of `name_len` bytes, none for 0, and a blob of `blob_len`
/// bytes.
fn read_challenge(ty: &str, name_len: usize, blob_len: usize) -> Result<AttestChallenge, c_int> {
    let ak_name = "000b1111111111111111111111111111111111111111111111111111111111111111";
    let name = if name_len == 0 {
        String::new()
    } else {
        format!(",\"name\":\"{}\"", "00".repeat(name_len))
    };
    let doc = format!(
        "{{\"schema\":1,\"kind\":\"shirudo-credential\",\"ek\":{{\"type\":\"{ty}\"{name}}},\
         \"ak_name\":\"{ak_name}\",\"credential_blob\":\"{}\",\"secret\":\"0001ff\"}}",
        "00".repeat(blob_len)
    );
    let dir = crate::testutil::TempDir::new();

    std::fs::write(dir.join("challenge.json"), doc).unwrap();
    challenge_read(&dir.cpath("challenge.json"))
}

/// The type names the key, and each key has a name and a blob of one
/// length: the blob's HMAC is the size of the name's digest.
#[test]
#[cfg_attr(miri, ignore = "io::read opens files with O_NONBLOCK")]
fn a_challenge_names_its_endorsement_key() {
    let c = read_challenge("ecc-p384", EK_NAME_LEN, ID_OBJECT_SHA384_LEN).unwrap();
    assert!(!c.ek_rsa);
    assert_eq!(c.ek_name.len(), EK_NAME_LEN);
    assert_eq!(c.blob.len(), ID_OBJECT_SHA384_LEN);
    assert_eq!(c.secret.len(), 3);
    let c = read_challenge("rsa", NAME_LEN, ID_OBJECT_LEN).unwrap();
    assert!(c.ek_rsa);
    assert_eq!(c.ek_name.len(), NAME_LEN);
    assert_eq!(c.blob.len(), ID_OBJECT_LEN);

    for (ty, name_len, blob_len) in [
        ("ecc-p384", EK_NAME_LEN, ID_OBJECT_LEN),
        ("ecc-p384", NAME_LEN, ID_OBJECT_SHA384_LEN),
        ("ecc-p384", NAME_LEN, ID_OBJECT_LEN),
        ("ecc-p384", EK_NAME_LEN, ID_OBJECT_SHA384_LEN + 1),
        ("ecc-p384", 0, ID_OBJECT_SHA384_LEN),
        ("rsa", NAME_LEN, ID_OBJECT_SHA384_LEN),
        ("rsa", EK_NAME_LEN, ID_OBJECT_LEN),
        ("rsa", NAME_LEN - 1, ID_OBJECT_LEN),
        ("rsa", 0, ID_OBJECT_LEN),
        ("ecc-p256", NAME_LEN, ID_OBJECT_LEN),
        ("ecc", EK_NAME_LEN, ID_OBJECT_SHA384_LEN),
    ] {
        assert_eq!(
            read_challenge(ty, name_len, blob_len).err(),
            Some(-EINVAL),
            "{ty} {name_len} {blob_len}"
        );
    }
}

/// A challenge document with `kind`, an endorsement key of type `ty` and
/// a blob of `blob_digits` hex digits.
fn challenge_doc(kind: &str, ty: &str, blob_digits: usize) -> String {
    // Each key has a name of one length, as it has a blob of one.
    let name_digits = 2 * if ty == "rsa" { NAME_LEN } else { EK_NAME_LEN };
    format!(
        "{{\"kind\":\"{kind}\",\"ek\":{{\"type\":\"{ty}\",\"name\":\"{}\"}},\
         \"ak_name\":\"000b{}\",\"credential_blob\":\"{}\",\"secret\":\"0102\"}}",
        "a".repeat(name_digits),
        "0".repeat(64),
        "a".repeat(blob_digits)
    )
}

#[test]
fn challenge_parses_from_a_buffer() {
    let (rsa_blob, blob) = (2 * ID_OBJECT_LEN, 2 * ID_OBJECT_SHA384_LEN);
    let c =
        challenge_parse(challenge_doc("shirudo-credential", "rsa", rsa_blob).as_bytes()).unwrap();
    assert!(c.ek_rsa);
    assert_eq!(c.blob.len(), ID_OBJECT_LEN);
    assert_eq!(c.secret, [1, 2]);
    assert_eq!(c.ak_name[1], 0x0b);
    let c =
        challenge_parse(challenge_doc("shirudo-credential", "ecc-p384", blob).as_bytes()).unwrap();
    assert!(!c.ek_rsa);

    for (kind, ty, digits) in [
        ("shirudo-evidence", "ecc-p384", blob),
        ("shirudo-credential", "dsa", blob),
        ("shirudo-credential", "ecc-p384", blob - 2),
        ("shirudo-credential", "ecc-p384", blob + 2),
        // A blob of the other key's size.
        ("shirudo-credential", "ecc-p384", rsa_blob),
    ] {
        assert_eq!(
            challenge_parse(challenge_doc(kind, ty, digits).as_bytes()).err(),
            Some(-EINVAL),
            "{kind} {ty} {digits}"
        );
    }
    assert_eq!(challenge_parse(b"{}").err(), Some(-EINVAL));
    assert_eq!(challenge_parse(b"").err(), Some(-EINVAL));

    let mut big = vec![b' '; CHALLENGE_MAX + 1];
    let doc = challenge_doc("shirudo-credential", "ecc-p384", blob);
    big[..doc.len()].copy_from_slice(doc.as_bytes());
    assert!(challenge_parse(&big[..CHALLENGE_MAX]).is_ok());
    assert_eq!(challenge_parse(&big).err(), Some(-EINVAL));
}

// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::*;
use crate::util::tpm_wire::ID_OBJECT_LEN;

const AK: &str = "000b1111111111111111111111111111111111111111111111111111111111111111";
const NONCE: &str = "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";

/// The blob and the name of a credential for an endorsement key on RSA
/// and on P-384.
fn rsa_blob() -> String {
    "a".repeat(2 * ID_OBJECT_LEN)
}
fn blob() -> String {
    "a".repeat(2 * ID_OBJECT_SHA384_LEN)
}
fn rsa_name() -> String {
    "3".repeat(2 * NAME_LEN)
}
fn name() -> String {
    "3".repeat(2 * EK_NAME_LEN)
}

fn credential_of(kind: &str, ty: &str, name: &str, blob: &str) -> String {
    format!(
        "{{\"kind\":\"{kind}\",\"ek\":{{\"type\":\"{ty}\",\"name\":\"{name}\"}},\
         \"ak_name\":\"{AK}\",\"credential_blob\":\"{blob}\",\"secret\":\"0102\"}}"
    )
}

fn credential(kind: &str) -> String {
    credential_of(kind, "ecc-p384", &name(), &blob())
}

fn challenge_doc(schema: &str, nonce: &str, session: &str, credential: &str) -> String {
    format!(
        "{{\"schema\":\"{schema}\",\"nonce\":\"{nonce}\",\"session\":\"{session}\",\
         \"challenge\":{credential}}}"
    )
}

fn result_doc(members: &str) -> String {
    format!("{{\"schema\":\"shirudo.enroll.result/1\",{members}}}")
}

fn has(doc: &[u8], part: &str) -> bool {
    crate::text::find(doc, part.as_bytes()).is_some()
}

#[test]
fn instance_id_is_i_and_8_to_17_hex() {
    assert_eq!(
        instance_id(b"i-0af01c0123456789a\n").unwrap(),
        b"i-0af01c0123456789a"
    );
    assert_eq!(instance_id(b"i-0af01c01").unwrap(), b"i-0af01c01");
    for bad in [
        &b"i-0af01c0"[..],
        b"i-0af01c0123456789ab",
        b"i-0AF01C01",
        b"j-0af01c01",
        b"i-0af01c01\n\n",
        b"i-0af01c01 ",
        b"i-0af\x001c01",
        b"Not Specified\n",
        b"",
        b"\n",
    ] {
        assert_eq!(instance_id(bad).err(), Some(-EINVAL), "{bad:?}");
    }
}

#[test]
fn request_names_the_instance_or_the_endorsement_key() {
    let mut id = Identity {
        aws: true,
        ak_name: [0x11; NAME_LEN],
        instance_id: b"i-0af01c01".to_vec(),
        ..Identity::default()
    };
    let doc = request_emit(&id).unwrap();
    assert!(has(&doc, "\"schema\":\"shirudo.enroll.request/1\""));
    assert!(has(&doc, "\"provider\":\"aws\""));
    assert!(has(&doc, "\"instance\":{\"id\":\"i-0af01c01\"}"));
    assert!(!has(&doc, "\"ek\""));
    assert!(!has(&doc, "\"tenant_token\""));

    id.tenant_token = b"YWNtZS10ZW5hbnQtdG9rZW4tMDE".to_vec();
    let doc = request_emit(&id).unwrap();
    assert!(has(
        &doc,
        "\"tenant_token\":\"YWNtZS10ZW5hbnQtdG9rZW4tMDE\""
    ));
    id.tenant_token = b"YWNtZS10ZW5hbnQ\"dG9rZW4tMDE".to_vec();
    assert_eq!(request_emit(&id).err(), Some(-EINVAL));
    id.tenant_token = vec![b'A'; tenant::TOKEN_MAX];

    id.aws = false;
    id.ek_rsa = true;
    id.ek_public = vec![0x00, 0x01];
    id.ek_name = vec![0x22; NAME_LEN];
    id.ek_cert = b"\x30\x01\x00".to_vec();
    let doc = request_emit(&id).unwrap();
    assert!(has(&doc, "\"provider\":\"tpm\""));
    assert!(has(&doc, "\"type\":\"rsa\",\"public\":\"0001\""));
    assert!(has(&doc, "\"ek_certificate\":\"MAEA\""));
    assert!(!has(&doc, "\"instance\""));

    id.ek_rsa = false;
    id.ek_name = vec![0x22; EK_NAME_LEN];
    let doc = request_emit(&id).unwrap();
    assert!(has(&doc, "\"type\":\"ecc-p384\",\"public\":\"0001\""));
    assert!(has(
        &doc,
        &format!("\"name\":\"{}\"}}", "2".repeat(2 * EK_NAME_LEN))
    ));
    id.ek_name = vec![0x22; EK_NAME_LEN + 1];
    assert_eq!(request_emit(&id).err(), Some(-E2BIG));
    id.ek_name = vec![0x22; EK_NAME_LEN];

    id.ek_cert = vec![0; EK_CERT_MAX + 1];
    assert_eq!(request_emit(&id).err(), Some(-E2BIG));
    id.ek_cert = vec![0; EK_CERT_MAX];
    id.ek_public = vec![0; PUBLIC_MAX];
    assert!(request_emit(&id).unwrap().len() <= REQUEST_MAX);
}

#[test]
fn challenge_carries_nonce_session_and_credential() {
    let c = challenge_parse(
        challenge_doc(
            "shirudo.enroll.challenge/1",
            NONCE,
            "c2Vzc2lvbi10b2tlbl8x",
            &credential("shirudo-credential"),
        )
        .as_bytes(),
    )
    .unwrap();
    assert_eq!(c.nonce, [0x0f; NONCE_LEN]);
    assert_eq!(c.session, b"c2Vzc2lvbi10b2tlbl8x");
    assert!(!c.challenge.ek_rsa);
    assert_eq!(c.challenge.blob.len(), ID_OBJECT_SHA384_LEN);
    assert_eq!(c.challenge.secret, [1, 2]);
    assert_eq!(c.challenge.ak_name[1], 0x0b);

    let rsa = credential_of("shirudo-credential", "rsa", &rsa_name(), &rsa_blob());
    let c =
        challenge_parse(challenge_doc("shirudo.enroll.challenge/1", NONCE, "abc", &rsa).as_bytes())
            .unwrap();
    assert!(c.challenge.ek_rsa);
    assert_eq!(c.challenge.blob.len(), ID_OBJECT_LEN);
}

#[test]
fn challenge_out_of_form_is_refused_whole() {
    let schema = "shirudo.enroll.challenge/1";
    let good = credential("shirudo-credential");
    let bad = [
        challenge_doc("shirudo.enroll.result/1", NONCE, "abc", &good),
        challenge_doc(schema, "0f0f", "abc", &good),
        challenge_doc(schema, NONCE, "", &good),
        challenge_doc(schema, NONCE, "a b", &good),
        challenge_doc(schema, NONCE, "a\\\"b", &good),
        challenge_doc(schema, NONCE, "abc=", &good),
        challenge_doc(schema, NONCE, "abc", &credential("shirudo-evidence")),
        challenge_doc(
            schema,
            NONCE,
            "abc",
            &credential_of("shirudo-credential", "ecc", &name(), &blob()),
        ),
        challenge_doc(
            schema,
            NONCE,
            "abc",
            &credential_of("shirudo-credential", "ecc-p384", &name(), &rsa_blob()),
        ),
        challenge_doc(
            schema,
            NONCE,
            "abc",
            &credential_of("shirudo-credential", "rsa", &rsa_name(), &blob()),
        ),
        challenge_doc(
            schema,
            NONCE,
            "abc",
            &credential_of("shirudo-credential", "ecc-p384", &rsa_name(), &blob()),
        ),
        challenge_doc(schema, NONCE, "abc", "{}"),
        challenge_doc(schema, NONCE, "abc", "\"text\""),
        format!("{{\"schema\":\"{schema}\",\"nonce\":\"{NONCE}\",\"session\":\"abc\"}}"),
        "{}".to_string(),
        String::new(),
    ];
    for doc in &bad {
        assert_eq!(
            challenge_parse(doc.as_bytes()).err(),
            Some(-EINVAL),
            "{doc}"
        );
    }
    let doc = challenge_doc(schema, NONCE, "abc", &good);
    let mut big = vec![b' '; CHALLENGE_MAX + 1];
    big[..doc.len()].copy_from_slice(doc.as_bytes());
    assert!(challenge_parse(&big[..CHALLENGE_MAX]).is_ok());
    assert_eq!(challenge_parse(&big).err(), Some(-EINVAL));
}

#[test]
fn session_longer_than_its_limit_is_refused() {
    let doc = |session: &str| {
        challenge_doc(
            "shirudo.enroll.challenge/1",
            NONCE,
            session,
            &credential("shirudo-credential"),
        )
    };
    assert!(challenge_parse(doc(&"A".repeat(SESSION_MAX)).as_bytes()).is_ok());
    assert_eq!(
        challenge_parse(doc(&"A".repeat(SESSION_MAX + 1)).as_bytes()).err(),
        Some(-EINVAL)
    );
}

#[test]
fn answer_wraps_the_evidence_with_the_session() {
    let evidence = b"{\"kind\":\"shirudo-evidence\"}";

    assert_eq!(
        answer_emit(b"abc-_9", evidence).unwrap(),
        b"{\"schema\":\"shirudo.enroll.answer/1\",\"session\":\"abc-_9\",\
          \"evidence\":{\"kind\":\"shirudo-evidence\"}}"
    );
    assert_eq!(answer_emit(b"a\"b", evidence).err(), Some(-EINVAL));
    assert_eq!(answer_emit(b"", evidence).err(), Some(-EINVAL));
}

#[test]
fn answer_takes_the_largest_evidence() {
    let mut evidence = vec![b' '; MAX_BYTES + 1];
    evidence[0] = b'{';
    evidence[MAX_BYTES - 1] = b'}';
    let session = vec![b'A'; SESSION_MAX];

    assert!(answer_emit(&session, &evidence[..MAX_BYTES]).unwrap().len() <= ANSWER_MAX);
    assert_eq!(answer_emit(&session, &evidence).err(), Some(-EINVAL));
}

#[test]
fn result_is_enrolled_or_refused_with_a_reason() {
    let r = result_parse(
        result_doc(&format!(
            "\"status\":\"enrolled\",\"ak_name\":\"{AK}\",\"node_id\":\"rack3-node07\""
        ))
        .as_bytes(),
    )
    .unwrap();
    assert!(r.enrolled);
    assert_eq!(r.ak_name.unwrap()[2], 0x11);
    assert_eq!(r.node_id, b"rack3-node07");
    assert_eq!(r.reason, Reason::None);

    let refused = |ak: &str, node: &str, reason: &str| {
        result_parse(
            result_doc(&format!(
                "\"status\":\"refused\",\"ak_name\":\"{ak}\",\"node_id\":\"{node}\",\
                 \"reason\":\"{reason}\""
            ))
            .as_bytes(),
        )
        .unwrap()
    };
    let r = refused(AK, "", "policy");
    assert!(!r.enrolled);
    assert_eq!(r.reason, Reason::Policy);
    let r = refused("", "", "expired");
    assert!(r.ak_name.is_none());
    assert_eq!(r.reason, Reason::Expired);
    assert_eq!(refused("", "n", "rebound").reason, Reason::Rebound);
    let r = refused("", "", "verify");
    assert_eq!(r.reason, Reason::Verify);
    assert_eq!(r.reason.name(), b"verify");
}

#[test]
fn result_out_of_form_is_refused_whole() {
    let bad = [
        result_doc(&format!(
            "\"status\":\"enrolled\",\"ak_name\":\"{AK}\",\"node_id\":\"n\",\"reason\":\"policy\""
        )),
        result_doc("\"status\":\"enrolled\",\"ak_name\":\"\",\"node_id\":\"n\""),
        result_doc(&format!(
            "\"status\":\"enrolled\",\"ak_name\":\"{AK}\",\"node_id\":\"\""
        )),
        result_doc("\"status\":\"enrolled\",\"ak_name\":\"000b\",\"node_id\":\"n\""),
        result_doc(&format!(
            "\"status\":\"enrolled\",\"ak_name\":\"{AK}\",\"node_id\":\"a\\u0001b\""
        )),
        result_doc(&format!(
            "\"status\":\"enrolled\",\"ak_name\":\"{AK}\",\"node_id\":\"a\\nb\""
        )),
        result_doc(&format!("\"status\":\"enrolled\",\"ak_name\":\"{AK}\"")),
        result_doc("\"status\":\"refused\",\"ak_name\":\"\",\"node_id\":\"\""),
        result_doc("\"status\":\"refused\",\"ak_name\":\"\",\"node_id\":\"\",\"reason\":\"\""),
        result_doc("\"status\":\"refused\",\"ak_name\":\"\",\"node_id\":\"\",\"reason\":\"other\""),
        result_doc(
            "\"status\":\"pending\",\"ak_name\":\"\",\"node_id\":\"\",\"reason\":\"policy\"",
        ),
        format!(
            "{{\"schema\":\"shirudo.enroll.challenge/1\",\"status\":\"enrolled\",\
             \"ak_name\":\"{AK}\",\"node_id\":\"n\"}}"
        ),
        "{}".to_string(),
        String::new(),
    ];
    for doc in &bad {
        assert_eq!(result_parse(doc.as_bytes()).err(), Some(-EINVAL), "{doc}");
    }
    let good = result_doc(&format!(
        "\"status\":\"enrolled\",\"ak_name\":\"{AK}\",\"node_id\":\"n\""
    ));
    let mut big = vec![b' '; RESULT_MAX + 1];
    big[..good.len()].copy_from_slice(good.as_bytes());
    assert!(result_parse(&big[..RESULT_MAX]).is_ok());
    assert_eq!(result_parse(&big).err(), Some(-EINVAL));
}

#[test]
fn tenant_digest_is_tagged() {
    let token = b"YWNtZS10ZW5hbnQtdG9rZW4tMDE";
    let a = tenant_digest(token).unwrap();

    assert_eq!(tenant_digest(token).unwrap(), a);
    assert_ne!(tenant_digest(b"YWNtZS10ZW5hbnQtdG9rZW4tMDI").unwrap(), a);
    // Never the plain SHA-256 a backend may keep of the token.
    assert_ne!(sha256_parts(token, b"").unwrap(), a);
}

#[test]
fn marker_is_four_lines_and_reads_back() {
    let mut marker = Marker {
        ak_name: [0x11; NAME_LEN],
        node_id: b"rack3 node07".to_vec(),
        url: b"https://enroll.example:8443".to_vec(),
        tenant_digest: [0x22; TENANT_DIGEST_LEN],
    };
    let mut text = marker_emit(&marker).unwrap();
    assert_eq!(
        text.len(),
        2 * NAME_LEN + 1 + 12 + 1 + 27 + 1 + 2 * TENANT_DIGEST_LEN + 1
    );
    assert_eq!(text.last(), Some(&b'\n'));
    assert_eq!(marker_parse(&text).unwrap(), marker);
    assert_eq!(
        marker_parse(&text[..text.len() - 2 * TENANT_DIGEST_LEN - 1]).err(),
        Some(-EINVAL)
    );

    assert_eq!(marker_parse(&text[..text.len() - 1]).err(), Some(-EINVAL));
    text.push(b'\n');
    assert_eq!(marker_parse(&text).err(), Some(-EINVAL));
    text.pop();
    text[2 * NAME_LEN + 3] = 0;
    assert_eq!(marker_parse(&text).err(), Some(-EINVAL));
    assert_eq!(marker_parse(b"").err(), Some(-EINVAL));
    assert_eq!(marker_parse(b"000b\nn\nu\n").err(), Some(-EINVAL));

    marker.node_id = b"a\nb".to_vec();
    assert_eq!(marker_emit(&marker).err(), Some(-EINVAL));
    marker.node_id.clear();
    assert_eq!(marker_emit(&marker).err(), Some(-EINVAL));
}

// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use super::*;

const TOKEN: &str = "YWNtZS10ZW5hbnQtdG9rZW4tMDE";
const AK_HEX: &str = "000b1111111111111111111111111111111111111111111111111111111111111111";
const DIGEST: &str = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn assignment(members: &str) -> String {
    format!("{{\"schema\":\"shirudo.tree.assignment/1\",{members}}}")
}

fn assigned(tree: &str, endpoint: &str, reference: &str) -> String {
    assignment(&format!(
        "\"status\":\"assigned\",\"tree_id\":\"{tree}\",\"endpoint\":\"{endpoint}\",\"reference\":\"{reference}\""
    ))
}

fn parse(doc: &str) -> Result<TreeAssignment, c_int> {
    assignment_parse(doc.as_bytes())
}

fn url_of(endpoint: &str) -> Result<String, c_int> {
    url(endpoint.as_bytes(), URL_MAX).map(|u| String::from_utf8(u).unwrap())
}

#[test]
fn endpoint_names_a_service_by_its_scheme() {
    assert!(named(b"shirudo://backend.example:8443"));
    assert!(!named(b"oci://registry.example/tree"));
    assert!(!named(b"https://backend.example"));
    assert!(!named(b"shirudo:/backend"));
    assert!(!named(b""));
}

#[test]
fn url_is_https_with_the_query_path() {
    assert_eq!(
        url_of("shirudo://backend.example:8443").unwrap(),
        "https://backend.example:8443/v1/tree"
    );
    assert_eq!(
        url_of("shirudo://10.0.2.2:15447/").unwrap(),
        "https://10.0.2.2:15447/v1/tree"
    );
    assert_eq!(
        url_of("shirudo://backend/trees/prod//").unwrap(),
        "https://backend/trees/prod/v1/tree"
    );
    assert_eq!(
        url_of("shirudo://[fd00::1]:8443").unwrap(),
        "https://[fd00::1]:8443/v1/tree"
    );

    for refused in [
        "oci://registry.example/tree",
        "shirudo://",
        "shirudo:///trees",
        "shirudo://user@backend",
        "shirudo://backend?x=1",
        "shirudo://backend/a#b",
        "shirudo://backend/../admin",
        "shirudo://back end",
        "shirudo://backend/a\tb",
        "shirudo://backend\\evil",
    ] {
        assert_eq!(url_of(refused), Err(-EINVAL), "{refused}");
    }
    assert_eq!(
        url(b"shirudo://backend.example:8443", 32),
        Err(-ENAMETOOLONG)
    );
}

#[test]
fn query_names_the_attestation_key_and_the_tenant() {
    let mut ak = [0x11u8; NAME_LEN];
    ak[0] = 0x00;
    ak[1] = 0x0b;
    let q = query_emit(&ak, TOKEN.as_bytes(), QUERY_MAX).unwrap();
    assert!(q.len() < QUERY_MAX);
    assert_eq!(
        q,
        format!(
            "{{\"schema\":\"shirudo.tree.query/1\",\"ak_name\":\"{AK_HEX}\",\"tenant_token\":\"{TOKEN}\"}}"
        )
        .as_bytes()
    );
    assert!(query_emit(&ak, TOKEN.as_bytes(), 16).is_err());
    assert_eq!(query_emit(&ak, b"", QUERY_MAX), Err(-EINVAL));
    assert_eq!(
        query_emit(&ak, b"YWNtZS10ZW5hbnQ\"dG9rZW4tMDE", QUERY_MAX),
        Err(-EINVAL)
    );

    // The longest token fits.
    let longest = vec![b'A'; tenant::TOKEN_MAX];
    assert!(query_emit(&ak, &longest, QUERY_MAX).is_ok());
}

#[test]
fn assignment_names_a_tree_and_where_it_is() {
    let a = parse(&assigned(
        "fleet-base",
        "oci://registry.example:5443/shirudo/fleet",
        "stable",
    ))
    .unwrap();

    assert!(a.assigned);
    assert_eq!(cstr(&a.tree_id), b"fleet-base");
    assert_eq!(
        cstr(&a.endpoint),
        b"oci://registry.example:5443/shirudo/fleet"
    );
    assert_eq!(cstr(&a.reference), b"stable");
    assert!(parse(&assigned("t", "oci://r/t", DIGEST)).unwrap().assigned);
}

#[test]
fn unassigned_names_nothing() {
    let a = parse(&assignment("\"status\":\"unassigned\"")).unwrap();

    assert!(!a.assigned);
    assert_eq!(cstr(&a.tree_id), b"");
    assert_eq!(
        parse(&assignment(
            "\"status\":\"unassigned\",\"tree_id\":\"fleet-base\""
        ))
        .err(),
        Some(-EINVAL)
    );
    assert_eq!(
        parse(&assignment(
            "\"status\":\"unassigned\",\"reference\":\"stable\""
        ))
        .err(),
        Some(-EINVAL)
    );
}

#[test]
fn assignment_is_whole_or_refused() {
    let docs = [
        String::new(),
        "[]".into(),
        "{\"schema\":\"shirudo.tree.assignment/2\",\"status\":\"unassigned\"}".into(),
        "{\"status\":\"unassigned\"}".into(),
        assignment("\"status\":\"moved\""),
        assignment("\"tree_id\":\"fleet-base\""),
        assignment("\"status\":\"assigned\",\"tree_id\":\"t\",\"endpoint\":\"oci://r/t\""),
        assignment("\"status\":\"assigned\",\"tree_id\":\"t\",\"reference\":\"stable\""),
        assignment("\"status\":\"assigned\",\"endpoint\":\"oci://r/t\",\"reference\":\"stable\""),
        assigned("../t", "oci://r/t", "stable"),
        assigned("", "oci://r/t", "stable"),
        assigned("t", "https://r/t", "stable"),
        assigned("t", "shirudo://r/t", "stable"),
        assigned("t", "oci://", "stable"),
        assigned("t", "oci:///t", "stable"),
        assigned("t", "oci://user@r/t", "stable"),
        assigned("t", "oci://r/t?x", "stable"),
        assigned("t", "oci://r/../t", "stable"),
        assigned("t", "oci://r/t t", "stable"),
        assigned("t", "oci://r/t\\\\n", "stable"),
        assigned("t", "oci://r/t", ""),
        assigned("t", "oci://r/t", "a/b"),
        assigned("t", "oci://r/t", "a..b"),
        assigned("t", "oci://r/t", "a#b"),
        assigned("t", "oci://r/t", "a b"),
        assignment(
            "\"status\":\"assigned\",\"tree_id\":\"t\",\"tree_id\":\"u\",\"endpoint\":\"oci://r/t\",\"reference\":\"stable\"",
        ),
    ];

    for doc in &docs {
        assert_eq!(parse(doc).err(), Some(-EINVAL), "{doc}");
    }
}

#[test]
fn assignment_past_its_size_is_refused() {
    let whole = assignment("\"status\":\"unassigned\"");
    // Blanks after a whole assignment, up to and past the limit.
    let mut doc = whole.into_bytes();
    doc.resize(ASSIGNMENT_MAX + 1, b' ');

    assert!(assignment_parse(&doc[..ASSIGNMENT_MAX]).is_ok());
    assert_eq!(assignment_parse(&doc).err(), Some(-EINVAL));
}

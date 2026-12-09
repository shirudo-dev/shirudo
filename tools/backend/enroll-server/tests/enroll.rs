// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The service end to end, in-process: its TLS front, both handlers,
//! the stub shirudo, a fake EC2 and a fake ClickHouse.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use enroll_server::enroll::ec2::{Ec2Error, Instance, Scope};
use enroll_server::enroll::proto;
use enroll_server::tpm;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, PartialEq)]
enum P {
    Aws,
    Tpm,
}

impl P {
    fn request(self, node: &Node) -> String {
        match self {
            P::Aws => node.aws_request(INSTANCE),
            P::Tpm => node.tpm_request(),
        }
    }

    fn node_id(self) -> &'static str {
        match self {
            P::Aws => INSTANCE,
            P::Tpm => "rack3-node07",
        }
    }
}

/// Runs a case under both providers.
macro_rules! both {
    ($name:ident, $case:ident) => {
        mod $name {
            use super::*;

            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn aws() {
                $case(P::Aws).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn tpm() {
                $case(P::Tpm).await;
            }
        }
    };
}

/// Asks for a challenge, which must be given.
/// What ClickHouse was asked besides whether the token's tenant claims
/// the machine, which the tpm provider asks at every request.
fn after_claims(h: &Harness) -> Vec<&'static str> {
    let mut kinds = h.clickhouse.kinds();
    kinds.retain(|kind| *kind != "claim");
    kinds
}

async fn challenge(h: &Harness, p: P) -> Challenged {
    let (status, body) = h.post("/v1/enroll", p.request(&h.node)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    // ATTEST_CHALLENGE_MAX and 3 KiB.
    assert!(body.len() <= 19 * 1024);
    challenged(&body)
}

async fn answer(h: &Harness, session: &str, evidence: &str) -> (u16, Vec<u8>) {
    h.post("/v1/enroll/answer", answer_body(session, evidence))
        .await
}

fn sha256_hex(text: &str) -> String {
    enroll_server::hex::encode(&Sha256::digest(text.as_bytes()))
}

/// A refused result: all four members, and a reason.
fn assert_refused(reply: &(u16, Vec<u8>), status: u16, reason: &str, ak_name: &str, node_id: &str) {
    assert_eq!(reply.0, status, "{}", String::from_utf8_lossy(&reply.1));
    assert!(reply.1.len() <= 4096);
    let document: Value = serde_json::from_slice(&reply.1).unwrap();
    assert_eq!(
        document,
        json!({"schema": "shirudo.enroll.result/1", "status": "refused", "ak_name": ak_name,
               "node_id": node_id, "reason": reason})
    );
}

fn assert_enrolled(reply: &(u16, Vec<u8>), ak_name: &str, node_id: &str) {
    assert_eq!(reply.0, 200, "{}", String::from_utf8_lossy(&reply.1));
    let document: Value = serde_json::from_slice(&reply.1).unwrap();
    // No reason in an enrolled result.
    assert_eq!(
        document,
        json!({"schema": "shirudo.enroll.result/1", "status": "enrolled", "ak_name": ak_name, "node_id": node_id})
    );
}

async fn enrolled_case(p: P) {
    let h = Harness::start().await;
    let c = challenge(&h, p).await;

    // The reply as the target's parser takes it.
    assert_eq!(c.nonce.len(), 64);
    assert!(enroll_server::hex::is_hex(&c.nonce));
    assert!((1..=1024).contains(&c.session.len()));
    assert!(
        c.session
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert!(c.document.is_object());
    assert_eq!(c.document["kind"], "shirudo-credential");
    assert_eq!(c.document["ak_name"], h.node.ak_name);
    assert_eq!(c.document["ek"]["type"], "rsa");
    assert!(c.document["secret"].is_string());
    assert_eq!(after_claims(&h), Vec::<&str>::new());

    let evidence = h.node.evidence(&c.nonce, &c.credential);
    let reply = answer(&h, &c.session, &evidence).await;
    assert_enrolled(&reply, &h.node.ak_name, p.node_id());

    // The record goes in before the binding, the binding last.
    assert_eq!(after_claims(&h), ["select", "record", "node", "binding"]);
    let select = &h.clickhouse.of_kind("select")[0];
    assert_eq!(select.params["ak"], h.node.ak_name);
    assert!(!select.query.contains(&h.node.ak_name));
    assert_eq!(
        (select.user.as_str(), select.key.as_str()),
        ("enroll", "s3cret-key")
    );

    let node = &h.clickhouse.of_kind("node")[0];
    assert!(
        node.query
            .contains("argMinStateIf(node_id, toDateTime64(0.001, 3), node_id != ''), 'enrolled'")
    );
    assert_eq!(
        node.row(),
        json!({"ak_name": h.node.ak_name, "node_id": p.node_id()})
    );
    let source = if p == P::Aws {
        "aws:123456789012"
    } else {
        "machines:acme"
    };
    assert_eq!(
        h.clickhouse.of_kind("binding")[0].row(),
        json!({"ak_name": h.node.ak_name, "ek_name": h.node.ek_name, "node_id": p.node_id(), "source": source, "tenant": TENANT})
    );

    // A new binding's record is whole: the check can be repeated
    // offline from it.
    let records = h.clickhouse.records();
    assert_eq!(records.len(), 1);
    let (subject, account, region, image) = match p {
        P::Aws => (INSTANCE, ACCOUNT, "eu-central-1", IMAGE),
        P::Tpm => (h.node.ek_name.as_str(), "", "", ""),
    };
    assert_eq!(
        records[0],
        json!({
            "verdict": "enrolled", "reason": "", "provider": if p == P::Aws { "aws" } else { "tpm" },
            "ak_name": h.node.ak_name, "ek_name": h.node.ek_name, "ek_public": h.node.ek_public,
            "ek_certificate": h.node.ek_certificate, "node_id": p.node_id(), "source": source,
            "tenant": TENANT, "subject": subject, "account": account, "region": region, "image_id": image,
            "boot_id": "0f0e0d0c-0b0a-0908-0706-050403020100", "nonce": c.nonce, "credential": c.credential,
            "report": "  OK    nonce: the one requested\n  OK    attestation key: the pinned key\n  OK    endorsement key: the pinned key\n  OK    credential: the one the challenge carried\nverdict: ok\n",
            "answer": evidence, "answer_sha256": "",
        })
    );

    // What the command was run with: an argument vector, the provider's
    // way of vouching for the key, and scratch files that are gone.
    let log = h.attest_log();
    assert_eq!(log.len(), 2);
    let vouched = match p {
        P::Aws => format!("--ek-name {}", h.node.ek_name),
        P::Tpm => format!("--ek-ca {}", h.bundle_path()),
    };
    assert_eq!(
        log[0],
        format!(
            "attest challenge --evidence keys.json --ak-name {} {vouched} --output challenge.json",
            h.node.ak_name
        )
    );
    assert_eq!(
        log[1],
        format!(
            "attest verify --evidence evidence.json --nonce {} --ak-name {} --ek-name {} --expect-credential <credential>",
            c.nonce, h.node.ak_name, h.node.ek_name
        )
    );
    assert_eq!(h.service.commands_run(), 2);
}
both!(enrolled, enrolled_case);

async fn replayed_case(p: P) {
    let h = Harness::start().await;
    let c = challenge(&h, p).await;
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    assert_enrolled(
        &answer(&h, &c.session, &evidence).await,
        &h.node.ak_name,
        p.node_id(),
    );
    // The same answer again is verified again and ends as a repeat.
    assert_enrolled(
        &answer(&h, &c.session, &evidence).await,
        &h.node.ak_name,
        p.node_id(),
    );
    assert_eq!(
        after_claims(&h),
        ["select", "record", "node", "binding", "select"]
    );
    assert_eq!(h.clickhouse.records().len(), 1);
    assert_eq!(h.attest_log().len(), 3);

    // A second enrollment of the bound key, as after --force, too.
    let again = challenge(&h, p).await;
    assert_ne!(again.session, c.session);
    let evidence = h.node.evidence(&again.nonce, &again.credential);
    assert_enrolled(
        &answer(&h, &again.session, &evidence).await,
        &h.node.ak_name,
        p.node_id(),
    );
    assert_eq!(h.clickhouse.records().len(), 1);
    assert_eq!(h.clickhouse.of_kind("binding").len(), 1);
}
both!(replayed, replayed_case);

async fn expired_case(p: P) {
    let h = Harness::start().await;
    let c = challenge(&h, p).await;
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    h.clock.store(START + 599, Ordering::SeqCst);
    let runs = h.service.commands_run();
    h.clock.store(START + 600, Ordering::SeqCst);
    assert_refused(
        &answer(&h, &c.session, &evidence).await,
        410,
        "expired",
        "",
        "",
    );
    assert_eq!(h.service.commands_run(), runs);
    assert!(after_claims(&h).is_empty());
    // One second earlier it still answers.
    h.clock.store(START + 599, Ordering::SeqCst);
    assert_enrolled(
        &answer(&h, &c.session, &evidence).await,
        &h.node.ak_name,
        p.node_id(),
    );
}
both!(expired_token, expired_case);

async fn unreadable_case(p: P) {
    let h = Harness::start().await;
    let c = challenge(&h, p).await;
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    let runs = h.service.commands_run();

    // One character changed, at the start, in the middle, at the end.
    for at in [0, c.session.len() / 2, c.session.len() - 1] {
        let mut changed = c.session.clone().into_bytes();
        changed[at] = if changed[at] == b'A' { b'B' } else { b'A' };
        let changed = String::from_utf8(changed).unwrap();
        assert_refused(
            &answer(&h, &changed, &evidence).await,
            410,
            "expired",
            "",
            "",
        );
    }
    assert_refused(
        &answer(&h, &c.session[..c.session.len() - 4], &evidence).await,
        410,
        "expired",
        "",
        "",
    );
    assert_refused(&answer(&h, "AAAA", &evidence).await, 410, "expired", "", "");

    // A token another instance sealed, as after a restart.
    let other = Harness::start().await;
    let theirs = challenge(&other, p).await;
    let reply = answer(
        &h,
        &theirs.session,
        &h.node.evidence(&theirs.nonce, &theirs.credential),
    )
    .await;
    assert_refused(&reply, 410, "expired", "", "");

    assert_eq!(h.service.commands_run(), runs);
    assert!(after_claims(&h).is_empty());
    // The node starts over and enrolls.
    assert_enrolled(
        &answer(&h, &c.session, &evidence).await,
        &h.node.ak_name,
        p.node_id(),
    );
}
both!(unreadable_token, unreadable_case);

async fn mismatch_case(p: P) {
    let h = Harness::start().await;
    let c = challenge(&h, p).await;
    let runs = h.service.commands_run();
    let other = Node::new(9);

    let wrong_nonce = h.node.evidence(&"00".repeat(32), &c.credential);
    let wrong_ak = Node {
        ak_name: other.ak_name.clone(),
        ..h.node.clone()
    }
    .evidence(&c.nonce, &c.credential);
    for evidence in [
        wrong_nonce.as_str(),
        wrong_ak.as_str(),
        "{}",
        r#"{"nonce":7,"ak":{"name":[]}}"#,
    ] {
        let reply = answer(&h, &c.session, evidence).await;
        assert_refused(&reply, 403, "verify", &h.node.ak_name, p.node_id());
    }
    // No command ran and nothing was recorded.
    assert_eq!(h.service.commands_run(), runs);
    assert_eq!(h.attest_log().len(), 1);
    assert!(after_claims(&h).is_empty());
}
both!(evidence_of_another_session, mismatch_case);

async fn verify_failure_case(p: P) {
    let h = Harness::start().await;
    let c = challenge(&h, p).await;
    // A node that could not recover the credential.
    let guess = h.node.evidence(&c.nonce, &"00".repeat(32));
    let reply = answer(&h, &c.session, &guess).await;
    assert_refused(&reply, 403, "verify", &h.node.ak_name, p.node_id());

    // The refusal's record is bounded: the report and a digest.
    assert_eq!(after_claims(&h), ["record"]);
    let record = &h.clickhouse.records()[0];
    assert_eq!(record["verdict"], "refused");
    assert_eq!(record["reason"], "verify");
    assert_eq!(record["ak_name"], h.node.ak_name);
    assert_eq!(record["answer_sha256"], sha256_hex(&guess));
    for empty in [
        "answer",
        "nonce",
        "credential",
        "ek_public",
        "ek_certificate",
    ] {
        assert_eq!(record[empty], "", "{empty}");
    }
    let report = record["report"].as_str().unwrap();
    assert!(report.contains("  FAIL  credential") && report.ends_with("verdict: fail\n"));
    assert!(report.len() <= 8192);

    // Nothing was used up: the same token still answers.
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    assert_enrolled(
        &answer(&h, &c.session, &evidence).await,
        &h.node.ak_name,
        p.node_id(),
    );
    assert_eq!(
        after_claims(&h),
        ["record", "select", "record", "node", "binding"]
    );
}
both!(verify_failure, verify_failure_case);

async fn not_evidence_case(p: P) {
    let h = Harness::start().await;
    let c = challenge(&h, p).await;
    // attest verify exits 2 on a document it cannot read as evidence.
    h.stub_env("export STUB_ATTEST_STATUS=2");
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    assert_refused(
        &answer(&h, &c.session, &evidence).await,
        403,
        "verify",
        &h.node.ak_name,
        p.node_id(),
    );
    // Any other end of the command is the service's trouble.
    h.stub_env("export STUB_ATTEST_STATUS=70");
    assert_eq!(answer(&h, &c.session, &evidence).await.0, 503);
    assert_eq!(h.post("/v1/enroll", p.request(&h.node)).await.0, 503);
    assert!(h.clickhouse.of_kind("binding").is_empty());
}
both!(command_exit_status, not_evidence_case);

async fn rebound_case(p: P) {
    let h = Harness::start().await;
    // The key is bound to another node already.
    h.clickhouse
        .bind(&h.node.ak_name, &h.node.ek_name, "edge-09", TENANT);
    let c = challenge(&h, p).await;
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    let reply = answer(&h, &c.session, &evidence).await;
    assert_refused(&reply, 409, "rebound", &h.node.ak_name, p.node_id());
    assert_eq!(after_claims(&h), ["select", "record"]);
    let record = &h.clickhouse.records()[0];
    assert_eq!(
        (record["verdict"].as_str(), record["reason"].as_str()),
        (Some("refused"), Some("rebound"))
    );
    assert_eq!(record["answer"], "");
    assert_eq!(record["answer_sha256"], sha256_hex(&evidence));

    // Bound under another endorsement key is a rebinding too.
    h.clickhouse
        .bind(&h.node.ak_name, &Node::new(9).ek_name, p.node_id(), TENANT);
    assert_refused(
        &answer(&h, &c.session, &evidence).await,
        409,
        "rebound",
        &h.node.ak_name,
        p.node_id(),
    );

    // So is the same key and node in another tenant: a key does not
    // move between tenants by enrolling again.
    h.clickhouse
        .bind(&h.node.ak_name, &h.node.ek_name, p.node_id(), "other");
    assert_refused(
        &answer(&h, &c.session, &evidence).await,
        409,
        "rebound",
        &h.node.ak_name,
        p.node_id(),
    );
    assert!(h.clickhouse.of_kind("binding").is_empty());
    assert!(h.clickhouse.of_kind("node").is_empty());
}
both!(rebound, rebound_case);

async fn rate_limit_case(p: P) {
    let h = Harness::start_with(Options {
        burst: 3,
        ..Options::default()
    })
    .await;
    let c = challenge(&h, p).await;
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    assert_eq!(answer(&h, &c.session, &evidence).await.0, 200);
    // A malformed request counts as well.
    assert_eq!(h.post("/v1/enroll", "{").await.0, 400);
    let runs = h.service.commands_run();
    assert_eq!(h.post("/v1/enroll", p.request(&h.node)).await.0, 429);
    assert_eq!(answer(&h, &c.session, &evidence).await.0, 429);
    assert_eq!(h.service.commands_run(), runs);
    // The health check is not a request a node makes.
    assert_eq!(h.send("GET", "/healthz", "").await.0, 200);
}
both!(per_address_limit, rate_limit_case);

async fn command_cap_case(p: P) {
    let h = Harness::start_with(Options {
        commands: 1,
        ..Options::default()
    })
    .await;
    h.stub_env("export STUB_ATTEST_SLEEP=2");
    let request = p.request(&h.node);
    let (first, second) = tokio::join!(h.post("/v1/enroll", request.clone()), async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        h.post("/v1/enroll", request.clone()).await
    });
    assert_eq!((first.0, second.0), (200, 429));
}
both!(command_cap, command_cap_case);

async fn command_timeout_case(p: P) {
    let h = Harness::start_with(Options {
        command_timeout: Duration::from_millis(300),
        ..Options::default()
    })
    .await;
    h.stub_env("export STUB_ATTEST_SLEEP=20");
    assert_eq!(h.post("/v1/enroll", p.request(&h.node)).await.0, 503);
}
both!(command_timeout, command_timeout_case);

async fn sizes_case(p: P) {
    let h = Harness::start().await;
    let c = challenge(&h, p).await;
    let runs = h.service.commands_run();

    // A declared length over the cap is refused before the body: none
    // is sent here, and the reply comes all the same.
    for (path, over) in [
        ("/v1/enroll", 8 * 1024 + 1),
        ("/v1/enroll/answer", proto::ANSWER_MAX + 1),
    ] {
        let head =
            format!("POST {path} HTTP/1.1\r\nHost: enroll.test\r\nContent-Length: {over}\r\n\r\n");
        let reply = h.raw(head.as_bytes()).await;
        assert!(reply.starts_with("HTTP/1.1 413 "), "{path}: {reply}");
    }
    // A body that does not declare its length is cut off at the cap.
    let mut chunked = b"POST /v1/enroll HTTP/1.1\r\nHost: enroll.test\r\nTransfer-Encoding: chunked\r\n\r\n2400\r\n".to_vec();
    chunked.extend_from_slice(&[b' '; 0x2400]);
    chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    assert!(h.raw(&chunked).await.starts_with("HTTP/1.1 413 "));
    let unparsable =
        b"POST /v1/enroll HTTP/1.1\r\nHost: enroll.test\r\nContent-Length: 1, 2\r\n\r\n";
    assert!(h.raw(unparsable).await.starts_with("HTTP/1.1 400 "));

    // At the cap a request is read, and then refused for what it is.
    let padded = format!("{}{}", p.request(&h.node), " ".repeat(8 * 1024));
    assert_eq!(
        h.post("/v1/enroll", &padded.as_bytes()[..8 * 1024]).await.0,
        200
    );
    assert_eq!(h.post("/v1/enroll", padded).await.0, 413);

    // A large answer, of the size real evidence has, passes.
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    let large = evidence.replacen(
        r#""eventlog":[]"#,
        &format!(r#""eventlog":["{}"]"#, "e".repeat(2 << 20)),
        1,
    );
    assert_enrolled(
        &answer(&h, &c.session, &large).await,
        &h.node.ak_name,
        p.node_id(),
    );
    assert_eq!(
        h.clickhouse.records()[0]["answer"].as_str().unwrap().len(),
        large.len()
    );

    let before = h.service.commands_run();
    let good = p.request(&h.node);
    for bad in [
        String::new(),
        "{".to_string(),
        "[]".to_string(),
        good.replace("request/1", "request/9"),
        good.replacen('{', r#"{"extra":1,"#, 1),
        good.replace(&h.node.ak_name, &h.node.ak_name.to_uppercase()),
        good.replace(r#""provider":"aws""#, r#""provider":"tpm""#)
            .replace(r#""provider":"tpm","#, r#""provider":"aws","#),
        format!("{good}{good}"),
    ] {
        if bad == good {
            continue;
        }
        assert_eq!(h.post("/v1/enroll", bad.clone()).await.0, 400, "{bad}");
    }
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    for bad in [
        "{}".to_string(),
        answer_body(&c.session, "[]"),
        answer_body(&format!("{}=", c.session), &evidence),
        answer_body(&c.session.replace('-', "+").replace('_', "/"), "7"),
        answer_body(&c.session, &evidence).replacen('{', r#"{"credential":"00","#, 1),
        answer_body(&c.session, &evidence).replace("answer/1", "request/1"),
    ] {
        assert_eq!(
            h.post("/v1/enroll/answer", bad.clone()).await.0,
            400,
            "{}",
            &bad[..bad.len().min(80)]
        );
    }
    assert_eq!(h.service.commands_run(), before);
    assert!(runs <= before);

    // Members in any order are one request.
    let request: Value = serde_json::from_str(&good).unwrap();
    let mut reversed = String::from("{");
    for (n, (key, value)) in request.as_object().unwrap().iter().rev().enumerate() {
        reversed.push_str(&format!(
            "{}{}:{}",
            if n == 0 { "" } else { "," },
            json!(key),
            value
        ));
    }
    reversed.push('}');
    assert_ne!(reversed, good);
    assert_eq!(h.post("/v1/enroll", reversed).await.0, 200);
    let swapped = format!(
        r#"{{"evidence":{evidence},"session":"{}","schema":"shirudo.enroll.answer/1"}}"#,
        c.session
    );
    assert_enrolled(
        &h.post("/v1/enroll/answer", swapped).await,
        &h.node.ak_name,
        p.node_id(),
    );

    assert_eq!(h.send("GET", "/v1/enroll", "").await.0, 405);
    assert_eq!(h.send("POST", "/healthz", "").await.0, 405);
    assert_eq!(h.send("POST", "/v1/enroll/", "").await.0, 404);
    assert_eq!(h.send("GET", "/", "").await.0, 404);
}
both!(sizes_and_malformed, sizes_case);

async fn tls_case(p: P) {
    use rustls::crypto::aws_lc_rs::kx_group::{
        SECP256R1, SECP256R1MLKEM768, SECP384R1, X25519, X25519MLKEM768,
    };
    use rustls::version::{TLS12, TLS13};

    let h = Harness::start().await;
    // Each hybrid group alone is taken.
    for group in [X25519MLKEM768, SECP256R1MLKEM768] {
        assert!(
            h.connect(h.with_groups(vec![group], &[&TLS13]))
                .await
                .is_ok()
        );
    }
    // A classical-only client is refused at the handshake, whatever
    // the version.
    let classical = vec![X25519, SECP256R1, SECP384R1];
    let refused = h.connect(h.with_groups(classical.clone(), &[&TLS13])).await;
    assert!(refused.is_err());
    assert!(
        h.connect(h.with_groups(classical.clone(), &[&TLS12]))
            .await
            .is_err()
    );
    assert!(
        h.connect(h.with_groups(classical, &[&TLS13, &TLS12]))
            .await
            .is_err()
    );
    // So is TLS 1.2 from a client that has the hybrid groups.
    assert!(
        h.connect(h.with_groups(vec![X25519MLKEM768, X25519], &[&TLS12]))
            .await
            .is_err()
    );
    // None of them reached a handler.
    assert_eq!(h.service.commands_run(), 0);
    assert_eq!(h.post("/v1/enroll", p.request(&h.node)).await.0, 200);
}
both!(classical_client_refused, tls_case);

async fn clickhouse_down_case(p: P) {
    let h = Harness::start().await;
    let c = challenge(&h, p).await;
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    h.clickhouse.down.store(true, Ordering::SeqCst);
    assert_eq!(answer(&h, &c.session, &evidence).await.0, 503);
    assert_eq!(answer(&h, &c.session, &evidence).await.0, 503);
    // Once it is back the same token enrolls.
    h.clickhouse.down.store(false, Ordering::SeqCst);
    assert_enrolled(
        &answer(&h, &c.session, &evidence).await,
        &h.node.ak_name,
        p.node_id(),
    );
    assert_eq!(after_claims(&h), ["select", "record", "node", "binding"]);
}
both!(clickhouse_down, clickhouse_down_case);

async fn interrupted_case(p: P) {
    let h = Harness::start().await;
    let c = challenge(&h, p).await;
    let evidence = h.node.evidence(&c.nonce, &c.credential);

    // The record cannot be written: nothing is bound.
    *h.clickhouse.fail_kind.lock().unwrap() = Some("record");
    assert_eq!(answer(&h, &c.session, &evidence).await.0, 503);
    assert_eq!(after_claims(&h), ["select", "record"]);

    // The record went in and the binding did not. The key is still
    // unbound, so the next answer writes all three again: a second
    // record row for the key, never a binding without one.
    *h.clickhouse.fail_kind.lock().unwrap() = Some("binding");
    assert_eq!(answer(&h, &c.session, &evidence).await.0, 503);
    *h.clickhouse.fail_kind.lock().unwrap() = None;
    assert_enrolled(
        &answer(&h, &c.session, &evidence).await,
        &h.node.ak_name,
        p.node_id(),
    );
    assert_eq!(
        after_claims(&h),
        [
            "select", "record", "select", "record", "node", "binding", "select", "record", "node",
            "binding"
        ]
    );
    assert_enrolled(
        &answer(&h, &c.session, &evidence).await,
        &h.node.ak_name,
        p.node_id(),
    );
    assert_eq!(h.clickhouse.records().len(), 3);
}
both!(interrupted_enrollment, interrupted_case);

async fn secrets_case(p: P) {
    let h = Harness::start().await;
    let c = challenge(&h, p).await;
    let guess = h.node.evidence(&c.nonce, &"00".repeat(32));
    answer(&h, &c.session, &guess).await;
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    assert_enrolled(
        &answer(&h, &c.session, &evidence).await,
        &h.node.ak_name,
        p.node_id(),
    );
    h.clickhouse.down.store(true, Ordering::SeqCst);
    answer(&h, &c.session, &evidence).await;

    let log = log_text();
    // The nonce names the exchange in the log.
    assert!(log.contains(&c.nonce));
    assert!(log.contains("challenge issued") && log.contains("enrolled"));
    // The credential and the token never do, nor the ClickHouse key.
    assert!(!log.contains(&c.credential));
    assert!(!log.contains(&c.session));
    assert!(!log.contains(&c.session[..24]));
    assert!(!log.contains("s3cret-key"));
    // The stub's log shows the command line without the credential.
    assert!(!h.attest_log().join("\n").contains(&c.credential));
}
both!(secrets_stay_out_of_the_log, secrets_case);

async fn shutdown_case(p: P) {
    let mut h = Harness::start().await;
    assert_eq!(h.post("/v1/enroll", p.request(&h.node)).await.0, 200);
    // An idle connection does not hold the service up.
    let idle = h.connect(h.hybrid()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(8), h.stop())
        .await
        .unwrap();
    drop(idle);
    assert!(h.connect(h.hybrid()).await.is_err());
}
both!(stops_on_request, shutdown_case);

/// A token no tenant has, and the token of a tenant the node is not
/// in, are refused alike, before any command runs.
async fn tenant_token_case(p: P) {
    let h = Harness::start().await;
    for token in [OTHER_TOKEN, "bm8tdGVuYW50LWhhcy10aGlzLXRva2Vu"] {
        let request = p.request(&h.node).replace(TOKEN, token);
        let reply = h.post("/v1/enroll", request).await;
        assert_refused(&reply, 403, "policy", &h.node.ak_name, "");
    }
    assert_eq!(h.service.commands_run(), 0);
    let log = log_text();
    assert!(!log.contains(TOKEN) && !log.contains(OTHER_TOKEN));
    // The node's own token still enrolls it.
    challenge(&h, p).await;
}
both!(tenant_token, tenant_token_case);

/// The request of the harness's node with another token.
fn request_with(h: &Harness, p: P, token: &str) -> String {
    p.request(&h.node).replace(TOKEN, token)
}

/// A token made for an operator is in shirudo.tenant_tokens and in no
/// policy. It enrolls a node of its tenant as a token of the policy
/// does, into a tenant for which the policy names no token at all.
async fn minted_token_case(p: P) {
    let h = Harness::start_with(Options {
        policy_tokens: false,
        ..Options::default()
    })
    .await;
    // The policy names no token now, so the one it named is unknown.
    let reply = h.post("/v1/enroll", p.request(&h.node)).await;
    assert_refused(&reply, 403, "policy", &h.node.ak_name, "");

    h.clickhouse.mint(MINTED_TOKEN, TENANT);
    let (status, body) = h
        .post("/v1/enroll", request_with(&h, p, MINTED_TOKEN))
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let c = challenged(&body);
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    assert_enrolled(
        &answer(&h, &c.session, &evidence).await,
        &h.node.ak_name,
        p.node_id(),
    );
    // The binding and its record are the tenant's.
    assert_eq!(h.clickhouse.records()[0]["tenant"], TENANT);
    assert_eq!(h.clickhouse.of_kind("binding")[0].row()["tenant"], TENANT);

    // The lookup carries the digest, and nothing carries the token.
    let lookups = h.clickhouse.of_kind("token");
    assert_eq!(lookups.len(), 2);
    assert_eq!(lookups[1].params["digest"], sha256_hex(MINTED_TOKEN));
    assert_eq!(lookups[1].params["source"], "operator");
    for query in h.clickhouse.queries.lock().unwrap().iter() {
        let sent = format!("{} {:?} {}", query.query, query.params, query.body);
        assert!(!sent.contains(MINTED_TOKEN), "{sent}");
    }
    assert!(!log_text().contains(MINTED_TOKEN));
}
both!(minted_token, minted_token_case);

/// The table is asked for every request, so a token stops working with
/// the request after its operator retired it.
async fn retired_token_case(p: P) {
    let h = Harness::start().await;
    let request = || request_with(&h, p, MINTED_TOKEN);
    h.clickhouse.mint(MINTED_TOKEN, TENANT);
    assert_eq!(h.post("/v1/enroll", request()).await.0, 200);
    assert_eq!(h.post("/v1/enroll", request()).await.0, 200);
    let commands = h.service.commands_run();

    h.clickhouse.retire(MINTED_TOKEN, TENANT);
    let reply = h.post("/v1/enroll", request()).await;
    assert_refused(&reply, 403, "policy", &h.node.ak_name, "");
    assert_eq!(h.service.commands_run(), commands);
    // One lookup a request: none of the three was answered from memory.
    assert_eq!(h.clickhouse.of_kind("token").len(), 3);

    // Put again, it works again; the policy's token never asked.
    h.clickhouse.mint(MINTED_TOKEN, TENANT);
    assert_eq!(h.post("/v1/enroll", request()).await.0, 200);
    challenge(&h, p).await;
    assert_eq!(h.clickhouse.of_kind("token").len(), 4);
}
both!(retired_token, retired_token_case);

/// What the table holds and still enrolls nothing: a token of a tenant
/// the policy does not name, of a tenant whose machine the node is not,
/// and a row that is not an operator's. Each is refused as a token
/// nobody has.
async fn token_that_enrolls_nothing_case(p: P) {
    let h = Harness::start().await;
    let unknown = h
        .post(
            "/v1/enroll",
            request_with(&h, p, "bm8tdGVuYW50LWhhcy10aGlzLXRva2Vu"),
        )
        .await;
    assert_refused(&unknown, 403, "policy", &h.node.ak_name, "");

    for (tenant, source) in [
        ("initech", "operator"),
        ("other", "operator"),
        (TENANT, "policy"),
    ] {
        h.clickhouse.put_token(MINTED_TOKEN, tenant, source, false);
        let reply = h
            .post("/v1/enroll", request_with(&h, p, MINTED_TOKEN))
            .await;
        assert_eq!(reply, unknown, "{tenant} {source}");
    }
    assert_eq!(h.service.commands_run(), 0);
    assert!(h.clickhouse.of_kind("record").is_empty());
}
both!(token_that_enrolls_nothing, token_that_enrolls_nothing_case);

/// ClickHouse failing while the service asks whose a token is answers
/// as its other failures do, and decides nothing.
async fn token_lookup_down_case(p: P) {
    let h = Harness::start().await;
    h.clickhouse.mint(MINTED_TOKEN, TENANT);
    let request = || request_with(&h, p, MINTED_TOKEN);
    let unavailable = (503, b"try again later\n".to_vec());

    h.clickhouse.down.store(true, Ordering::SeqCst);
    assert_eq!(h.post("/v1/enroll", request()).await, unavailable);
    h.clickhouse.down.store(false, Ordering::SeqCst);
    // A token of the policy needs no lookup.
    *h.clickhouse.fail_kind.lock().unwrap() = Some("token");
    challenge(&h, p).await;
    *h.clickhouse.fail_kind.lock().unwrap() = None;

    *h.clickhouse.fail_kind.lock().unwrap() = Some("token");
    assert_eq!(h.post("/v1/enroll", request()).await, unavailable);
    *h.clickhouse.fail_kind.lock().unwrap() = None;
    assert_eq!(h.post("/v1/enroll", request()).await.0, 200);
    assert!(log_text().contains("cannot look up the tenant of a token"));
}
both!(token_lookup_down, token_lookup_down_case);

/// A made-up claim costs little: under a token nobody has, the one
/// lookup that finds the token no tenant, with EC2 not asked about the
/// instance and no claim asked about the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_claim_costs_at_most_one_lookup() {
    let h = Harness::start().await;
    let aws = h
        .node
        .aws_request("i-0000000000000000f")
        .replace(TOKEN, MINTED_TOKEN);
    assert_eq!(h.post("/v1/enroll", aws).await.0, 403);
    assert_eq!(h.clickhouse.kinds(), ["token"]);
    assert_eq!(h.ec2.describes(), 0);
    let tpm = Node::new(7).tpm_request().replace(TOKEN, MINTED_TOKEN);
    assert_eq!(h.post("/v1/enroll", tpm).await.0, 403);
    assert_eq!(h.clickhouse.kinds(), ["token", "token"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_the_policy_lacks_is_refused() {
    let tpm_only = Harness::start_with(Options {
        aws: false,
        ..Options::default()
    })
    .await;
    let reply = tpm_only
        .post("/v1/enroll", tpm_only.node.aws_request(INSTANCE))
        .await;
    assert_refused(&reply, 403, "policy", &tpm_only.node.ak_name, "");
    assert_eq!(
        tpm_only
            .post("/v1/enroll", tpm_only.node.tpm_request())
            .await
            .0,
        200
    );

    let aws_only = Harness::start_with(Options {
        tpm: false,
        ..Options::default()
    })
    .await;
    let reply = aws_only
        .post("/v1/enroll", aws_only.node.tpm_request())
        .await;
    assert_refused(&reply, 403, "policy", &aws_only.node.ak_name, "");
    assert_eq!(aws_only.service.commands_run(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expect_pins_reach_attest_verify() {
    let pcr = "ab".repeat(32);
    let h = Harness::start_with(Options {
        expect: json!({"pcrs": {"7": pcr}, "require_initrd": true}),
        ..Options::default()
    })
    .await;
    let c = challenge(&h, P::Tpm).await;
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    assert_eq!(answer(&h, &c.session, &evidence).await.0, 200);
    assert!(h.attest_log()[1].ends_with(&format!(
        "--expect-credential <credential> --expect-pcr 7={pcr} --require-initrd"
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_peer_is_cut_off() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let second = Duration::from_secs(1);
    let h = Harness::start_with(Options {
        timeouts: enroll_server::server::Timeouts {
            handshake: second,
            header: second,
            body: second,
        },
        ..Options::default()
    })
    .await;
    let limit = Duration::from_secs(8);

    // A connection that never starts TLS.
    let mut silent = tokio::net::TcpStream::connect(h.addr).await.unwrap();
    let mut rest = Vec::new();
    let closed = tokio::time::timeout(limit, silent.read_to_end(&mut rest)).await;
    assert!(closed.is_ok(), "a silent connection stayed open");

    // A request head that never ends.
    let mut slow = h.connect(h.hybrid()).await.unwrap();
    slow.write_all(b"POST /v1/enroll HTTP/1.1\r\nHost: enroll.test\r\n")
        .await
        .unwrap();
    let closed = tokio::time::timeout(limit, slow.read_to_end(&mut rest)).await;
    assert!(closed.is_ok(), "an unfinished request head stayed open");

    // A body that stops short of its declared length.
    let reply = h
        .raw(b"POST /v1/enroll HTTP/1.1\r\nHost: enroll.test\r\nContent-Length: 100\r\n\r\n{\"schema\":")
        .await;
    assert!(reply.starts_with("HTTP/1.1 408 "), "{reply}");
    assert_eq!(h.service.commands_run(), 0);
    // A prompt peer is still served.
    assert_eq!(h.post("/v1/enroll", h.node.tpm_request()).await.0, 200);
}

// The aws provider.

/// What sets an instance apart from the one the policy allows.
type Change = fn(&mut Instance);

async fn aws_refused(h: &Harness, id: &str) {
    let reply = h.post("/v1/enroll", h.node.aws_request(id)).await;
    assert_refused(&reply, 403, "policy", &h.node.ak_name, "");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aws_refuses_what_the_policy_does_not_allow() {
    let h = Harness::start().await;
    let cases: [(&str, Change); 7] = [
        ("i-00000000000000001", |i| {
            i.owner_id = "999999999999".into()
        }),
        ("i-00000000000000002", |i| {
            i.image_id = "ami-ffffffffffffffff0".into()
        }),
        ("i-00000000000000003", |i| {
            i.tags.retain(|(key, _)| key != "shirudo:group")
        }),
        ("i-00000000000000004", |i| i.tags[0].1 = "prod-us".into()),
        ("i-00000000000000005", |i| i.state = "stopped".into()),
        ("i-00000000000000006", |i| i.state = "pending".into()),
        ("i-00000000000000007", |i| i.owner_id = String::new()),
    ];
    for (id, change) in cases {
        let mut instance = good_instance();
        change(&mut instance);
        h.ec2.put("eu-central-1", id, Ok(instance));
        h.ec2.put_ek(id, Ok(h.node.aws_ek()));
        aws_refused(&h, id).await;
    }
    // An instance of a region the policy does not name is unknown.
    h.ec2
        .put("us-east-1", "i-00000000000000008", Ok(good_instance()));
    aws_refused(&h, "i-00000000000000008").await;
    // None got as far as its key or a command.
    assert_eq!(h.ec2.ek_fetches(), 0);
    assert_eq!(h.service.commands_run(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aws_unknown_instance_and_the_refusal_cache() {
    let h = Harness::start().await;
    let unknown = "i-0fffffffffffffff0";
    aws_refused(&h, unknown).await;
    // One call per region of the policy, in its order.
    assert_eq!(
        *h.ec2.described.lock().unwrap(),
        ["eu-central-1", "eu-west-1"]
    );
    // A burst of requests for it is refused from the cache.
    aws_refused(&h, unknown).await;
    aws_refused(&h, unknown).await;
    assert_eq!(h.ec2.describes(), 2);

    // An allowed instance is described once, and its key fetched once.
    for _ in 0..3 {
        challenge(&h, P::Aws).await;
    }
    assert_eq!(h.ec2.describes(), 3);
    assert_eq!(h.ec2.ek_fetches(), 1);
}

/// An instance that asked before EC2 listed it enrolls when it asks
/// again, as its unit does after a pause longer than the refusal lasts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aws_refused_instance_is_looked_for_again() {
    let h = Harness::start().await;
    let late = "i-0fffffffffffffff1";
    aws_refused(&h, late).await;
    h.ec2.put("eu-central-1", late, Ok(good_instance()));
    h.ec2.put_ek(late, Ok(h.node.aws_ek()));
    aws_refused(&h, late).await;
    tokio::time::sleep(enroll_server::enroll::service::REFUSAL_TTL + Duration::from_millis(100))
        .await;
    let reply = h.post("/v1/enroll", h.node.aws_request(late)).await;
    assert_eq!(reply.0, 200);
    assert_eq!(h.ec2.describes(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aws_false_instance_id() {
    let h = Harness::start().await;
    // Another machine claims the instance. It gets a challenge made
    // for the instance's endorsement key, which it does not hold.
    let liar = Node::new(7);
    let (status, body) = h.post("/v1/enroll", liar.aws_request(INSTANCE)).await;
    assert_eq!(status, 200);
    let c = challenged(&body);
    assert!(h.attest_log()[0].contains(&format!("--ek-name {}", h.node.ek_name)));
    // It answers with its own keys and a guessed credential.
    let reply = answer(&h, &c.session, &liar.evidence(&c.nonce, &"00".repeat(32))).await;
    assert_refused(&reply, 403, "verify", &liar.ak_name, INSTANCE);
    // Even with the credential, its endorsement key is not the pinned
    // one.
    let reply = answer(&h, &c.session, &liar.evidence(&c.nonce, &c.credential)).await;
    assert_refused(&reply, 403, "verify", &liar.ak_name, INSTANCE);
    assert!(h.clickhouse.of_kind("binding").is_empty());
    assert!(h.clickhouse.of_kind("node").is_empty());
    // The instance's own node is not held up by any of it.
    let c = challenge(&h, P::Aws).await;
    let reply = answer(&h, &c.session, &h.node.evidence(&c.nonce, &c.credential)).await;
    assert_enrolled(&reply, &h.node.ak_name, INSTANCE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aws_instance_in_the_second_region() {
    let h = Harness::start().await;
    let id = "i-0aaaaaaaaaaaaaaa0";
    h.ec2.put("eu-west-1", id, Ok(good_instance()));
    h.ec2.put_ek(id, Ok(h.node.aws_ek()));
    let (status, body) = h.post("/v1/enroll", h.node.aws_request(id)).await;
    assert_eq!(status, 200);
    assert_eq!(
        *h.ec2.described.lock().unwrap(),
        ["eu-central-1", "eu-west-1"]
    );
    // The key comes from the region that knew the instance.
    assert_eq!(*h.ec2.ek_fetched.lock().unwrap(), ["eu-west-1"]);
    let c = challenged(&body);
    let reply = answer(&h, &c.session, &h.node.evidence(&c.nonce, &c.credential)).await;
    assert_enrolled(&reply, &h.node.ak_name, id);
    let record = &h.clickhouse.records()[0];
    assert_eq!(
        (record["region"].as_str(), record["subject"].as_str()),
        (Some("eu-west-1"), Some(id))
    );
    // The cache kept the region: no further search.
    assert_eq!(h.post("/v1/enroll", h.node.aws_request(id)).await.0, 200);
    assert_eq!(h.ec2.describes(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aws_trouble_is_503_and_not_remembered() {
    let h = Harness::start().await;
    for trouble in [
        "RequestLimitExceeded: throttled",
        "UnauthorizedOperation: access denied",
    ] {
        h.ec2.put(
            "eu-central-1",
            INSTANCE,
            Err(Ec2Error::Unavailable(trouble.into())),
        );
        assert_eq!(
            h.post("/v1/enroll", h.node.aws_request(INSTANCE)).await.0,
            503
        );
    }
    // The search stops at the failing region: the next one is not
    // taken for an answer about the instance.
    assert_eq!(
        *h.ec2.described.lock().unwrap(),
        ["eu-central-1", "eu-central-1"]
    );
    h.ec2.put("eu-central-1", INSTANCE, Ok(good_instance()));

    for trouble in ["Throttling: slow down", "AccessDenied: no"] {
        h.ec2
            .put_ek(INSTANCE, Err(Ec2Error::Unavailable(trouble.into())));
        assert_eq!(
            h.post("/v1/enroll", h.node.aws_request(INSTANCE)).await.0,
            503
        );
    }
    assert_eq!(h.service.commands_run(), 0);
    // Once EC2 answers, so does the service.
    h.ec2.put_ek(INSTANCE, Ok(h.node.aws_ek()));
    assert_eq!(
        h.post("/v1/enroll", h.node.aws_request(INSTANCE)).await.0,
        200
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aws_endorsement_key_the_service_does_not_accept() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let h = Harness::start().await;
    let mut oversized = vec![0x00, 0x01, 0x00, 0x0b];
    oversized.resize(513, 0);
    for bad in [
        Ok("not base64 at all!".to_string()),
        Ok(String::new()),
        // An ECC key, where only RSA is the instance's template.
        Ok(STANDARD.encode([0x00, 0x23, 0x00, 0x0b, 1, 2, 3, 4])),
        Ok(STANDARD.encode(&oversized)),
        Ok("A".repeat(1 << 16)),
        // The instance has no NitroTPM.
        Err(Ec2Error::Refused("InvalidParameterValue: no TPM".into())),
    ] {
        h.ec2.put_ek(INSTANCE, bad);
        aws_refused(&h, INSTANCE).await;
    }
    assert_eq!(h.service.commands_run(), 0);
    // A bad key is not kept: the good one is read afresh.
    h.ec2.put_ek(INSTANCE, Ok(h.node.aws_ek()));
    assert_eq!(
        h.post("/v1/enroll", h.node.aws_request(INSTANCE)).await.0,
        200
    );
    assert_eq!(h.ec2.ek_fetches(), 7);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aws_any_image_when_the_policy_names_none() {
    let h = Harness::start_with(Options {
        image_ids: Value::Null,
        ..Options::default()
    })
    .await;
    let mut instance = good_instance();
    instance.image_id = "ami-ffffffffffffffff0".into();
    h.ec2.put("eu-central-1", INSTANCE, Ok(instance));
    assert_eq!(
        h.post("/v1/enroll", h.node.aws_request(INSTANCE)).await.0,
        200
    );
}

// The tpm provider.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tpm_key_no_tenant_claims() {
    let h = Harness::start().await;
    // A genuine key, with a certificate the bundle takes, that no
    // tenant claims.
    let stranger = Node {
        ek_certificate: h.node.ek_certificate.clone(),
        ..Node::new(5)
    };
    let reply = h.post("/v1/enroll", stranger.tpm_request()).await;
    assert_refused(&reply, 403, "policy", &stranger.ak_name, "");
    assert_eq!(h.service.commands_run(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tpm_name_that_is_not_its_public_areas() {
    let h = Harness::start().await;
    // A claimed key's name over another key's public area.
    let forged = Node {
        ek_public: Node::new(5).ek_public,
        ..h.node.clone()
    };
    assert_ne!(
        tpm::name(&enroll_server::hex::decode(&forged.ek_public).unwrap()),
        forged.ek_name
    );
    let reply = h.post("/v1/enroll", forged.tpm_request()).await;
    assert_refused(&reply, 403, "policy", &forged.ak_name, "");
    assert_eq!(h.service.commands_run(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tpm_certificate_that_does_not_chain() {
    let h = Harness::start().await;
    // A claimed key under a certificate of a foreign CA.
    let foreign = Node {
        ek_certificate: Node::new(5).ek_certificate,
        ..h.node.clone()
    };
    let reply = h.post("/v1/enroll", foreign.tpm_request()).await;
    assert_refused(&reply, 403, "policy", &foreign.ak_name, "");
    // attest challenge decided that, with the policy's bundle and no
    // --ek-name, which would waive the certificate.
    let log = h.attest_log();
    assert_eq!(log.len(), 1);
    assert!(log[0].contains("--ek-ca ") && !log[0].contains("--ek-name"));
    assert!(after_claims(&h).is_empty());
    assert_eq!(h.post("/v1/enroll", h.node.tpm_request()).await.0, 200);
}

/// A machine nobody claimed yet, with a certificate the bundle takes.
fn stranger(h: &Harness) -> Node {
    Node {
        ek_certificate: h.node.ek_certificate.clone(),
        ..Node::new(5)
    }
}

const CLAIMANT: &str = "github-1001";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tpm_machine_its_tenant_claims() {
    let h = Harness::start().await;
    let machine = stranger(&h);
    let request = |token: &str| machine.tpm_request().replace(TOKEN, token);
    // The tenant is in no policy file: its token is one the tree
    // service made.
    h.clickhouse.mint(MINTED_TOKEN, CLAIMANT);

    // Its tenant does not claim the key yet.
    let reply = h.post("/v1/enroll", request(MINTED_TOKEN)).await;
    assert_refused(&reply, 403, "policy", &machine.ak_name, "");
    assert!(log_text().contains("the token's tenant does not claim the endorsement key"));

    h.clickhouse.claim(&machine.ek_name, CLAIMANT, "their-box");
    // A token of a tenant that does not claim it enrolls nothing, and
    // a token nobody has is not asked about any claim.
    let reply = h.post("/v1/enroll", request(TOKEN)).await;
    assert_refused(&reply, 403, "policy", &machine.ak_name, "");
    let asked = h.clickhouse.of_kind("claim").len();
    let reply = h
        .post("/v1/enroll", request("token-of-nobody-0123456789abcdef"))
        .await;
    assert_refused(&reply, 403, "policy", &machine.ak_name, "");
    assert_eq!(h.clickhouse.of_kind("claim").len(), asked);
    assert_eq!(h.service.commands_run(), 0);

    let (status, body) = h.post("/v1/enroll", request(MINTED_TOKEN)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let c = challenged(&body);
    let evidence = machine.evidence(&c.nonce, &c.credential);
    assert_enrolled(
        &answer(&h, &c.session, &evidence).await,
        &machine.ak_name,
        "their-box",
    );
    let record = &h.clickhouse.records()[0];
    assert_eq!(record["tenant"], CLAIMANT);
    assert_eq!(record["source"], "machines:github-1001");
    assert_eq!(h.clickhouse.of_kind("binding")[0].row()["tenant"], CLAIMANT);
    // The certificate was held against the policy's issuers, and the
    // lookup named the token's tenant.
    assert!(h.attest_log().iter().any(|line| line.contains("--ek-ca")));
    let lookup = h.clickhouse.of_kind("claim").pop().unwrap();
    assert_eq!(lookup.params["tenant"], CLAIMANT);
}

/// A TPM's P-384 endorsement key, whose name is a SHA-384, is claimed
/// and enrolled as the RSA one is, and the challenge is made for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tpm_machine_with_a_p384_key() {
    let h = Harness::start().await;
    let machine = Node {
        ek_certificate: h.node.ek_certificate.clone(),
        ..Node::p384(6)
    };
    assert_eq!(machine.ek_name.len(), 100);
    let request = machine.tpm_request().replace(TOKEN, MINTED_TOKEN);
    h.clickhouse.mint(MINTED_TOKEN, CLAIMANT);

    // A claim on the SHA-256 name of the same public area is no claim
    // on the key.
    let sha256 = tpm::name(&enroll_server::hex::decode(&machine.ek_public).unwrap());
    h.clickhouse.claim(&sha256, CLAIMANT, "their-box");
    let reply = h.post("/v1/enroll", request.clone()).await;
    assert_refused(&reply, 403, "policy", &machine.ak_name, "");
    let forged = Node {
        ek_name: sha256,
        ..machine.clone()
    };
    let reply = h
        .post(
            "/v1/enroll",
            forged.tpm_request().replace(TOKEN, MINTED_TOKEN),
        )
        .await;
    assert_refused(&reply, 403, "policy", &machine.ak_name, "");
    assert_eq!(h.service.commands_run(), 0);

    h.clickhouse.claim(&machine.ek_name, CLAIMANT, "their-box");
    let (status, body) = h.post("/v1/enroll", request).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let c = challenged(&body);
    assert_eq!(c.document["ek"]["type"], "ecc-p384");
    let evidence = machine.evidence(&c.nonce, &c.credential);
    assert_enrolled(
        &answer(&h, &c.session, &evidence).await,
        &machine.ak_name,
        "their-box",
    );
    let record = &h.clickhouse.records()[0];
    assert_eq!(record["ek_name"], machine.ek_name);
    assert_eq!(
        h.clickhouse.of_kind("binding")[0].row()["ek_name"],
        machine.ek_name
    );
}

/// A claim is its tenant's own: what another tenant claims on the same
/// key neither enrolls the machine there nor keeps it from enrolling
/// into the tenant whose token it carries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tpm_claims_of_other_tenants_change_nothing() {
    let h = Harness::start().await;
    let machine = stranger(&h);
    let request = || machine.tpm_request().replace(TOKEN, MINTED_TOKEN);
    h.clickhouse.mint(MINTED_TOKEN, CLAIMANT);

    // Another tenant claimed the key first, under another name.
    h.clickhouse
        .claim(&machine.ek_name, "github-1002", "squatted");
    let reply = h.post("/v1/enroll", request()).await;
    assert_refused(&reply, 403, "policy", &machine.ak_name, "");

    h.clickhouse.claim(&machine.ek_name, CLAIMANT, "their-box");
    let (status, body) = h.post("/v1/enroll", request()).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let c = challenged(&body);
    let evidence = machine.evidence(&c.nonce, &c.credential);
    assert_enrolled(
        &answer(&h, &c.session, &evidence).await,
        &machine.ak_name,
        "their-box",
    );
    assert_eq!(h.clickhouse.records()[0]["tenant"], CLAIMANT);

    // The table is asked for every request: once its tenant gives the
    // machine up, the other tenant's claim enrolls it nowhere.
    let asked = h.clickhouse.of_kind("claim").len();
    h.clickhouse.give_up(&machine.ek_name, CLAIMANT);
    let reply = h.post("/v1/enroll", request()).await;
    assert_refused(&reply, 403, "policy", &machine.ak_name, "");
    assert_eq!(h.clickhouse.of_kind("claim").len(), asked + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tpm_claim_lookup_down() {
    let h = Harness::start().await;
    let machine = stranger(&h);
    h.clickhouse.mint(MINTED_TOKEN, CLAIMANT);
    h.clickhouse.claim(&machine.ek_name, CLAIMANT, "their-box");
    let request = || machine.tpm_request().replace(TOKEN, MINTED_TOKEN);

    *h.clickhouse.fail_kind.lock().unwrap() = Some("claim");
    assert_eq!(h.post("/v1/enroll", request()).await.0, 503);
    *h.clickhouse.fail_kind.lock().unwrap() = Some("token");
    assert_eq!(h.post("/v1/enroll", request()).await.0, 503);
    assert_eq!(h.service.commands_run(), 0);
    *h.clickhouse.fail_kind.lock().unwrap() = None;

    // A row the tree service would not have written is no claim: one
    // without a node ID, and one of another tenant than was asked for.
    let key = (machine.ek_name.clone(), CLAIMANT.to_string());
    for row in [
        json!({"tenant": CLAIMANT, "node_id": ""}),
        json!({"tenant": CLAIMANT, "node_id": "a\tb"}),
        json!({"tenant": "github-1002", "node_id": "their-box"}),
    ] {
        h.clickhouse
            .machines
            .lock()
            .unwrap()
            .insert(key.clone(), row.clone());
        assert_eq!(h.post("/v1/enroll", request()).await.0, 503, "{row}");
    }
    assert!(log_text().contains("holds a row the tree service did not write"));
    h.clickhouse.claim(&machine.ek_name, CLAIMANT, "their-box");
    assert_eq!(h.post("/v1/enroll", request()).await.0, 200);
}

// An account a tenant registered.

const OWN_ACCOUNT: &str = "333344445555";
const RIVAL_TOKEN: &str = "cml2YWwtdGVuYW50LXRva2VuLWZvci1hd3Mtcm9sZXM";

/// The credentials the service has for an account under a tenant.
fn role_of(tenant: &str, account: &str) -> Scope {
    Scope::Role {
        account: account.into(),
        role: "shirudo-enroll".into(),
        external_id: format!("shirudo:{tenant}"),
    }
}

fn own_instance() -> Instance {
    Instance {
        owner_id: OWN_ACCOUNT.into(),
        ..good_instance()
    }
}

/// A service that assumes roles, with a tenant the policy does not
/// name: `solo`, made at a login, with a token of its own.
async fn roles_harness() -> Harness {
    let h = Harness::start_with(Options {
        aws_roles: true,
        ..Options::default()
    })
    .await;
    h.clickhouse.mint(MINTED_TOKEN, "solo");
    h
}

fn solo_request(h: &Harness, id: &str) -> String {
    h.node.aws_request(id).replace(TOKEN, MINTED_TOKEN)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_instance_of_a_registered_account_enrolls() {
    let h = roles_harness().await;
    let id = "i-0a0a0a0a0a0a0a0a0";
    h.clickhouse.register(
        "solo",
        OWN_ACCOUNT,
        json!({"regions": ["us-east-1", "us-west-2"], "image_ids": [IMAGE],
               "require_tags": {"shirudo:group": "prod-eu"}}),
    );
    let role = role_of("solo", OWN_ACCOUNT);
    h.ec2.put_in(&role, "us-west-2", id, Ok(own_instance()));
    h.ec2.put_ek_in(&role, id, Ok(h.node.aws_ek()));

    let (status, body) = h.post("/v1/enroll", solo_request(&h, id)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    // The regions of the row, in its order, and the key where the
    // instance was found.
    assert_eq!(*h.ec2.described.lock().unwrap(), ["us-east-1", "us-west-2"]);
    assert_eq!(*h.ec2.ek_fetched.lock().unwrap(), ["us-west-2"]);
    assert_eq!(h.clickhouse.kinds(), ["token", "accounts"]);

    let c = challenged(&body);
    let evidence = h.node.evidence(&c.nonce, &c.credential);
    let reply = answer(&h, &c.session, &evidence).await;
    // The instance ID names the node.
    assert_enrolled(&reply, &h.node.ak_name, id);
    let source = "aws-role:solo:333344445555";
    assert_eq!(
        h.clickhouse.of_kind("binding")[0].row(),
        json!({"ak_name": h.node.ak_name, "ek_name": h.node.ek_name, "node_id": id,
               "source": source, "tenant": "solo"})
    );
    let record = &h.clickhouse.records()[0];
    assert_eq!(record["verdict"], "enrolled");
    assert_eq!(record["source"], source);
    assert_eq!(record["tenant"], "solo");
    assert_eq!(record["subject"], id);
    assert_eq!(record["account"], OWN_ACCOUNT);
    assert_eq!(record["region"], "us-west-2");
    assert_eq!(record["image_id"], IMAGE);

    // Decided once: the same instance costs no call again.
    let (status, _) = h.post("/v1/enroll", solo_request(&h, id)).await;
    assert_eq!(status, 200);
    assert_eq!(h.ec2.describes(), 2);
    assert_eq!(h.ec2.ek_fetches(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_without_an_account_enrolls_once_it_registers_one() {
    let h = roles_harness().await;
    let id = "i-0b0b0b0b0b0b0b0b0";
    let role = role_of("solo", OWN_ACCOUNT);
    h.ec2.put_in(&role, "us-east-1", id, Ok(own_instance()));
    h.ec2.put_ek_in(&role, id, Ok(h.node.aws_ek()));

    let reply = h.post("/v1/enroll", solo_request(&h, id)).await;
    assert_refused(&reply, 403, "policy", &h.node.ak_name, "");
    assert_eq!(h.ec2.describes(), 0);
    assert!(log_text().contains("the token's tenant has no AWS account"));
    // That refusal is not remembered.
    h.clickhouse.register("solo", OWN_ACCOUNT, json!({}));
    assert_eq!(h.post("/v1/enroll", solo_request(&h, id)).await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registered_account_holds_its_instances_to_its_filters() {
    let h = roles_harness().await;
    h.clickhouse.register(
        "solo",
        OWN_ACCOUNT,
        json!({"image_ids": [IMAGE], "require_tags": {"shirudo:group": "prod-eu"}}),
    );
    let role = role_of("solo", OWN_ACCOUNT);
    let cases: [(&str, Change); 4] = [
        // What a role of one account says of another's instance is
        // not taken.
        ("i-0c000000000000001", |i| i.owner_id = ACCOUNT.into()),
        ("i-0c000000000000002", |i| {
            i.image_id = "ami-00000000".into()
        }),
        ("i-0c000000000000003", |i| i.tags.clear()),
        ("i-0c000000000000004", |i| i.state = "stopped".into()),
    ];
    for (id, change) in cases {
        let mut instance = own_instance();
        change(&mut instance);
        h.ec2.put_in(&role, "us-east-1", id, Ok(instance));
        h.ec2.put_ek_in(&role, id, Ok(h.node.aws_ek()));
        let reply = h.post("/v1/enroll", solo_request(&h, id)).await;
        assert_refused(&reply, 403, "policy", &h.node.ak_name, "");
    }
    // An instance the service's own credentials see is not the
    // tenant's, and neither is one of a region the row does not name.
    h.ec2
        .put("us-east-1", "i-0c000000000000005", Ok(own_instance()));
    h.ec2.put_in(
        &role,
        "eu-west-1",
        "i-0c000000000000006",
        Ok(own_instance()),
    );
    for id in ["i-0c000000000000005", "i-0c000000000000006"] {
        let reply = h.post("/v1/enroll", solo_request(&h, id)).await;
        assert_refused(&reply, 403, "policy", &h.node.ak_name, "");
    }
    assert_eq!(h.ec2.ek_fetches(), 0);
    assert_eq!(h.service.commands_run(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_is_assumed_as_the_tenant_of_the_token() {
    let h = roles_harness().await;
    h.clickhouse.mint(RIVAL_TOKEN, "rival");
    let id = "i-0d0d0d0d0d0d0d0d0";
    // Both register the account. Its role trusts the service under
    // the external ID of solo alone, so EC2 answers for solo alone.
    h.clickhouse.register("solo", OWN_ACCOUNT, json!({}));
    h.clickhouse.register("rival", OWN_ACCOUNT, json!({}));
    let role = role_of("solo", OWN_ACCOUNT);
    h.ec2.put_in(&role, "us-east-1", id, Ok(own_instance()));
    h.ec2.put_ek_in(&role, id, Ok(h.node.aws_ek()));
    h.ec2.put_in(
        &role_of("rival", OWN_ACCOUNT),
        "us-east-1",
        id,
        Err(Ec2Error::Unavailable("AccessDenied: sts:AssumeRole".into())),
    );

    // A role that cannot be assumed is no decision: try again later.
    let rival = h.node.aws_request(id).replace(TOKEN, RIVAL_TOKEN);
    for _ in 0..2 {
        let (status, body) = h.post("/v1/enroll", rival.clone()).await;
        assert_eq!((status, text(&body).as_str()), (503, "try again later\n"));
    }
    assert_eq!(h.ec2.describes(), 2);
    // And nothing of it reaches the tenant the role does trust.
    assert_eq!(h.post("/v1/enroll", solo_request(&h, id)).await.0, 200);
    // What solo was told is not told to rival either.
    assert_eq!(h.post("/v1/enroll", rival).await.0, 503);
    assert_eq!(h.ec2.ek_fetches(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_account_whose_role_fails_does_not_hide_another() {
    let h = roles_harness().await;
    let id = "i-0e0e0e0e0e0e0e0e0";
    let broken = "111100002222";
    h.clickhouse.register(
        "solo",
        broken,
        json!({"regions": ["us-east-1", "us-west-2"]}),
    );
    h.clickhouse.register("solo", OWN_ACCOUNT, json!({}));
    h.ec2.put_in(
        &role_of("solo", broken),
        "us-east-1",
        id,
        Err(Ec2Error::Unavailable("AccessDenied".into())),
    );
    // No account knows the instance and one could not be asked.
    assert_eq!(h.post("/v1/enroll", solo_request(&h, id)).await.0, 503);
    // The failed account is asked once, not in each of its regions.
    assert_eq!(*h.ec2.described.lock().unwrap(), ["us-east-1", "us-east-1"]);
    assert!(log_text().contains("aws-role:solo:111100002222"));

    let role = role_of("solo", OWN_ACCOUNT);
    h.ec2.put_in(&role, "us-east-1", id, Ok(own_instance()));
    h.ec2.put_ek_in(&role, id, Ok(h.node.aws_ek()));
    assert_eq!(h.post("/v1/enroll", solo_request(&h, id)).await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_of_the_policy_is_asked_with_the_services_own_role() {
    let h = Harness::start_with(Options {
        aws_roles: true,
        ..Options::default()
    })
    .await;
    // A row for a tenant the policy gives accounts is not read.
    h.clickhouse.register(TENANT, OWN_ACCOUNT, json!({}));
    challenge(&h, P::Aws).await;
    assert!(h.clickhouse.of_kind("accounts").is_empty());

    // Without aws_roles no row is read for anyone.
    let off = Harness::start().await;
    off.clickhouse.mint(MINTED_TOKEN, "solo");
    off.clickhouse.register("solo", OWN_ACCOUNT, json!({}));
    let reply = off.post("/v1/enroll", solo_request(&off, INSTANCE)).await;
    assert_refused(&reply, 403, "policy", &off.node.ak_name, "");
    assert!(off.clickhouse.of_kind("accounts").is_empty());
    assert_eq!(off.ec2.describes(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_the_tree_service_did_not_write_enrolls_nothing() {
    for more in [
        json!({"role": "arn:aws:iam::333344445555:role/x"}),
        json!({"regions": []}),
        json!({"account": "3333"}),
    ] {
        let h = roles_harness().await;
        h.clickhouse.register("solo", OWN_ACCOUNT, more);
        let (status, _) = h.post("/v1/enroll", solo_request(&h, INSTANCE)).await;
        assert_eq!(status, 503);
        assert_eq!(h.ec2.describes(), 0);
    }
    // FINAL leaves one row for an account.
    let h = roles_harness().await;
    h.clickhouse.register("solo", OWN_ACCOUNT, json!({}));
    h.clickhouse.register("solo", OWN_ACCOUNT, json!({}));
    assert_eq!(
        h.post("/v1/enroll", solo_request(&h, INSTANCE)).await.0,
        503
    );
    assert!(log_text().contains("holds a row the tree service did not write"));
}

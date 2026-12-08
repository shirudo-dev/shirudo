// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The SBOM service end to end, in-process: its listener behind the TLS
//! front, every call that reads the images of a tenant, the tokens and
//! the tenants, and a fake ClickHouse that holds the two tables.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::sbom::*;
use common::{log_text, refusal, text};
use enroll_server::sbom::store;
use serde_json::{Value, json};

/// The places of a list of images and its `next`.
fn listed(reply: &Value) -> (Vec<String>, Option<String>) {
    assert_eq!(reply["schema"], "shirudo.sbom.images/1", "{reply}");
    let images = reply["images"].as_array().unwrap().iter().map(|image| {
        assert!(image.get("schema").is_none());
        let root = image["image_root"].as_str().unwrap();
        format!(
            "{}/{}/{}",
            image["image_id"].as_str().unwrap(),
            image["image_version"].as_str().unwrap(),
            if root.is_empty() { "-" } else { root }
        )
    });
    (
        images.collect(),
        reply
            .get("next")
            .map(|next| next.as_str().unwrap().to_string()),
    )
}

/// The findings of a reply as `vuln_id package installed`, and `next`.
fn found(reply: &Value) -> (Vec<String>, Option<String>) {
    assert_eq!(reply["schema"], "shirudo.sbom.findings/1", "{reply}");
    let findings = reply["findings"].as_array().unwrap().iter().map(|f| {
        format!(
            "{} {} {}",
            f["vuln_id"].as_str().unwrap(),
            f["package"].as_str().unwrap(),
            f["installed"].as_str().unwrap()
        )
    });
    (
        findings.collect(),
        reply
            .get("next")
            .map(|next| next.as_str().unwrap().to_string()),
    )
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_call_with_a_good_token() {
    let h = SbomHarness::start().await;
    let rooted = format!("/v1/sboms/fleet-os/2026.11.1?root={ROOT}");

    // A scan reads the image: its row and its findings are what the
    // service answers from then on.
    let sha = sha256(sbom(1).as_bytes());
    let key = ("fleet-os", "2026.11.1", ROOT);
    h.store.scan("acme", key, &sha, "ok", START - 60);
    h.store.finding(
        "acme",
        &sha,
        START - 60,
        ("CVE-2026-0001", "openssl", "3.5.1"),
    );
    let scanned = json!({"schema": "shirudo.sbom.image/1", "image_id": "fleet-os",
        "image_version": "2026.11.1", "image_root": ROOT, "sbom_format": "cyclonedx-json",
        "sbom_sha256": sha, "built_at": 1_793_606_400u64, "state": "ok",
        "scanned_at": START - 60, "db_version": "2026-11-02T00:00:00Z"});
    assert_eq!(
        h.as_tenant("acme", "GET", &rooted, "").await,
        (200, scanned.clone())
    );
    // Without a root, it is another image, which acme does not have.
    let bare = "/v1/sboms/fleet-os/2026.11.1";
    assert_eq!(
        h.as_tenant("acme", "GET", bare, "").await,
        (404, json!("not found\n"))
    );
    let findings = format!("/v1/sboms/fleet-os/2026.11.1/findings?root={ROOT}");
    assert_eq!(
        h.as_tenant("acme", "GET", &findings, "").await,
        (
            200,
            json!({"schema": "shirudo.sbom.findings/1", "image_id": "fleet-os",
                   "image_version": "2026.11.1", "image_root": ROOT, "state": "ok",
                   "scanned_at": START - 60,
                   "findings": [{"vuln_id": "CVE-2026-0001", "package": "openssl",
                                 "installed": "3.5.1", "fixed": "", "severity": "HIGH"}]})
        )
    );

    // A list holds the image without a schema of its own.
    let (status, list) = h.as_tenant("acme", "GET", "/v1/sboms", "").await;
    let mut entry = scanned.clone();
    entry.as_object_mut().unwrap().remove("schema");
    assert_eq!(
        (status, list),
        (
            200,
            json!({"schema": "shirudo.sbom.images/1", "images": [entry]})
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_findings_are_those_of_the_newest_scan() {
    let h = SbomHarness::start().await;
    let findings = "/v1/sboms/fleet-os/1.0/findings";
    let sha = sha256(sbom(1).as_bytes());
    let other = sha256(sbom(2).as_bytes());
    h.store
        .scan("acme", ("fleet-os", "1.0", ""), &sha, "pending", 0);
    // Rows there are before any scan of the image: of another image
    // with the same SBOM.
    h.store
        .finding("acme", &sha, START - 7200, ("CVE-2025-0001", "zlib", "1.2"));
    let (status, reply) = h.as_tenant("acme", "GET", findings, "").await;
    assert_eq!(
        (status, reply),
        (
            200,
            json!({"schema": "shirudo.sbom.findings/1", "image_id": "fleet-os",
                   "image_version": "1.0", "image_root": "", "state": "pending",
                   "scanned_at": 0, "findings": []})
        )
    );
    assert_eq!(h.store.count(store::LIST_FINDINGS), 0);

    // Two scans: the row names the second, whose findings are the
    // answer.
    h.store
        .scan("acme", ("fleet-os", "1.0", ""), &sha, "ok", START - 3600);
    h.store.finding(
        "acme",
        &sha,
        START - 3600,
        ("CVE-2026-0001", "openssl", "3.5.1"),
    );
    h.store
        .finding("acme", &sha, START - 3600, ("CVE-2026-0002", "zlib", "1.3"));
    h.store
        .scan("acme", ("fleet-os", "1.0", ""), &sha, "ok", START - 60);
    h.store
        .finding("acme", &sha, START - 60, ("CVE-2026-0002", "zlib", "1.3"));
    h.store
        .finding("acme", &other, START - 60, ("CVE-2026-0003", "curl", "8.0"));
    let (_, reply) = h.as_tenant("acme", "GET", findings, "").await;
    assert_eq!(reply["scanned_at"], START - 60);
    assert_eq!(found(&reply), (strings(&["CVE-2026-0002 zlib 1.3"]), None));

    // A scan that refuses the image leaves a state and no findings.
    for state in [
        "missing",
        "hash_mismatch",
        "parse_error",
        "unsupported_format",
    ] {
        h.store
            .scan("acme", ("fleet-os", "1.0", ""), "", state, START);
        let (status, reply) = h.as_tenant("acme", "GET", findings, "").await;
        assert_eq!((status, &reply["state"]), (200, &json!(state)));
        assert_eq!(found(&reply), (Vec::new(), None));
        let (_, image) = h
            .as_tenant("acme", "GET", "/v1/sboms/fleet-os/1.0", "")
            .await;
        assert_eq!(
            (&image["state"], &image["sbom_sha256"]),
            (&json!(state), &json!(""))
        );
    }
    assert_eq!(h.store.count(store::LIST_FINDINGS), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_of_findings_is_cut_and_goes_on_after_a_pair() {
    let h = SbomHarness::start_with(SbomOptions {
        lists: (256, 4),
        ..SbomOptions::default()
    })
    .await;
    let findings = "/v1/sboms/fleet-os/1.0/findings";
    let sha = sha256(sbom(1).as_bytes());
    h.store
        .scan("acme", ("fleet-os", "1.0", ""), &sha, "ok", START);
    for finding in [
        ("CVE-2026-0003", "zlib", "1.3"),
        ("CVE-2026-0002", "github.com/x/y z", "2.0"),
        ("CVE-2026-0001", "openssl", "3.5.1"),
        ("CVE-2026-0002", "github.com/x/y z", "1.0"),
        ("CVE-2026-0002", "github.com/x/y z", "0.5"),
        ("CVE-2026-0004", "a&b=c%d", "1"),
        ("CVE-2026-0005", "é", "1"),
        ("CVE-2026-0006", "last", "1"),
    ] {
        h.store.finding("acme", &sha, START, finding);
    }
    let page = |query: &'static str| {
        let h = &h;
        async move {
            let (status, reply) = h
                .as_tenant("acme", "GET", &format!("{findings}{query}"), "")
                .await;
            assert_eq!(status, 200, "{query}: {reply}");
            found(&reply)
        }
    };
    // A cut inside a pair takes the whole pair, in order.
    let (first, next) = page("?limit=2").await;
    assert_eq!(
        first,
        strings(&[
            "CVE-2026-0001 openssl 3.5.1",
            "CVE-2026-0002 github.com/x/y z 0.5",
            "CVE-2026-0002 github.com/x/y z 1.0",
            "CVE-2026-0002 github.com/x/y z 2.0",
        ])
    );
    assert_eq!(
        next.as_deref(),
        Some("CVE-2026-0002/github.com%2Fx%2Fy%20z")
    );
    let (second, next) = page("?limit=2&after=CVE-2026-0002/github.com%2Fx%2Fy%20z").await;
    assert_eq!(
        second,
        strings(&["CVE-2026-0003 zlib 1.3", "CVE-2026-0004 a&b=c%d 1"])
    );
    assert_eq!(next.as_deref(), Some("CVE-2026-0004/a%26b%3Dc%25d"));
    let (third, next) = page("?after=CVE-2026-0004/a%26b%3Dc%25d&limit=2").await;
    assert_eq!(
        third,
        strings(&["CVE-2026-0005 é 1", "CVE-2026-0006 last 1"])
    );
    assert_eq!(next, None);
    // The policy's cut holds without a limit and against a larger one.
    for query in ["", "?limit=9999"] {
        let (all, next) = page(query).await;
        assert_eq!(all.len(), 4, "{query}");
        assert_eq!(
            next.as_deref(),
            Some("CVE-2026-0002/github.com%2Fx%2Fy%20z")
        );
    }
    // After the last one there is nothing, and no next.
    assert_eq!(page("?after=CVE-2026-0006/last").await, (Vec::new(), None));
    assert_eq!(page("?after=CVE-2026-0005/%C3%A9").await.0.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_of_images_is_cut_and_goes_on_after_an_image() {
    let h = SbomHarness::start_with(SbomOptions {
        lists: (3, 1024),
        ..SbomOptions::default()
    })
    .await;

    let sha = sha256(sbom(1).as_bytes());
    for (id, version, root) in [
        ("fleet-os", "1.0", ""),
        ("fleet-os", "1.1", ""),
        ("fleet-os", "1.2", ""),
        ("edge-os", "7", ""),
        ("fleet-os", "1.0", ROOT),
    ] {
        h.store.scan("acme", (id, version, root), &sha, "ok", START);
    }
    h.store.scan("globex", ("aaa", "1", ""), &sha, "ok", START);

    let page = |query: String| {
        let h = &h;
        async move {
            let (status, reply) = h
                .as_tenant("acme", "GET", &format!("/v1/sboms{query}"), "")
                .await;
            assert_eq!(status, 200, "{query}: {reply}");
            listed(&reply)
        }
    };
    let with_root = format!("fleet-os/1.0/{ROOT}");
    // The policy's three, without a limit and against a larger one.
    for query in ["", "?limit=100"] {
        let (images, next) = page(query.into()).await;
        assert_eq!(
            images,
            strings(&["edge-os/7/-", "fleet-os/1.0/-", &with_root])
        );
        assert_eq!(next.as_ref(), Some(&with_root));
    }
    let (rest, next) = page(format!("?after={with_root}")).await;
    assert_eq!(
        (rest, next),
        (strings(&["fleet-os/1.1/-", "fleet-os/1.2/-"]), None)
    );
    // A smaller limit, and a list that goes on after an image without
    // a root.
    let (two, next) = page("?limit=2".into()).await;
    assert_eq!(two, strings(&["edge-os/7/-", "fleet-os/1.0/-"]));
    assert_eq!(next.as_deref(), Some("fleet-os/1.0/-"));
    let (two, next) = page("?limit=2&after=fleet-os/1.0/-".into()).await;
    assert_eq!(two, strings(&[&with_root, "fleet-os/1.1/-"]));
    assert_eq!(next.as_deref(), Some("fleet-os/1.1/-"));
    // An image that is not there is a place all the same.
    let (rest, next) = page("?after=fleet-os/1.1.5/-".into()).await;
    assert_eq!((rest, next), (strings(&["fleet-os/1.2/-"]), None));
    assert_eq!(page("?after=zz/1/-".into()).await, (Vec::new(), None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_says_who_a_token_speaks_for() {
    let h = SbomHarness::start().await;
    let token = h.token("acme", "alice");
    let (status, session) = h
        .call(Some(&token), "GET", "/v1/session", "")
        .await
        .json_or_text();
    assert_eq!(status, 200);
    assert_eq!(
        session,
        json!({"schema": "shirudo.session/1", "tenant": "acme", "operator": "alice",
               "audience": "shirudo-sbom", "expires": START + 600})
    );
    let query = h.call(Some(&token), "GET", "/v1/session?tenant=acme", "");
    assert_eq!(query.await.status, 400);
    for method in ["PUT", "POST", "DELETE"] {
        let answer = h.call(Some(&token), method, "/v1/session", "").await;
        assert_eq!(answer.status, 405, "{method}");
    }
    let unauthorized = (401, "Bearer".to_string(), "unauthorized\n".to_string());
    assert_eq!(
        refusal(&h.call(None, "GET", "/v1/session", "").await),
        unauthorized
    );
    assert!(h.store.queries.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_without_a_good_token_is_refused() {
    let h = SbomHarness::start().await;
    let good = h.claims("acme", "alice");
    let with = |change: fn(&mut Value)| {
        let mut claims = good.clone();
        change(&mut claims);
        claims
    };
    let cases: Vec<(&str, String)> = vec![
        ("malformed", "a.b.c".into()),
        (
            // A token for the upatch service is none for this one.
            "the upatch service's audience",
            h.ed.token("ed", &with(|c| c["aud"] = json!("shirudo-upatch"))),
        ),
        (
            "the tree service's audience",
            h.ed.token("ed", &with(|c| c["aud"] = json!("shirudo-tree"))),
        ),
        (
            "another issuer",
            h.ed.token("ed", &with(|c| c["iss"] = json!("https://other.test"))),
        ),
        (
            "expired",
            h.ed.token(
                "ed",
                &with(|c| {
                    c["iat"] = json!(START - 7200);
                    c["exp"] = json!(START - 3600);
                }),
            ),
        ),
        ("a key the file lacks", h.ed.token("old", &good)),
        (
            "no tenant",
            h.ed.token(
                "ed",
                &with(|c| {
                    c.as_object_mut().unwrap().remove("tenant");
                }),
            ),
        ),
    ];
    let unauthorized = (401, "Bearer".to_string(), "unauthorized\n".to_string());
    let path = "/v1/sboms/fleet-os/1.0";
    for (what, token) in &cases {
        for (method, path, body) in [
            ("GET", path, String::new()),
            ("GET", "/v1/sboms/fleet-os/1.0/findings", String::new()),
            ("GET", "/v1/sboms", String::new()),
            ("GET", "/v1/session", String::new()),
            // A call that is malformed as well is unauthorized first.
            ("GET", "/v1/sboms/.x/1.0?root=1", String::new()),
        ] {
            let answer = h.call(Some(token), method, path, body).await;
            assert_eq!(refusal(&answer), unauthorized, "{what}: {method} {path}");
        }
    }
    // Nothing was asked of ClickHouse for any of them.
    assert!(h.store.queries.lock().unwrap().is_empty());

    // The token of either key passes, until it expires.
    for token in [h.ed.token("ed", &good), h.ec.token("ec", &good)] {
        assert_eq!(
            h.call(Some(&token), "GET", "/v1/sboms", "").await.status,
            200
        );
    }
    h.clock.store(START + 660, Ordering::SeqCst);
    let late = h.ed.token("ed", &good);
    assert_eq!(
        h.call(Some(&late), "GET", "/v1/sboms", "").await.status,
        401
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_call_is_refused() {
    let h = SbomHarness::start().await;
    h.store
        .scan("acme", ("fleet-os", "1.0", ""), "", "pending", 0);
    let queries = h.store.queries.lock().unwrap().len();
    let long = "a".repeat(256);
    let upper = ROOT.to_uppercase();
    let cases: Vec<(&str, String)> = vec![
        // Names out of their form.
        ("GET", "/v1/sboms/.fleet/1.0".into()),
        ("GET", "/v1/sboms/fleet-os/.1".into()),
        ("GET", format!("/v1/sboms/{long}/1.0")),
        ("GET", format!("/v1/sboms/fleet-os/{long}/findings")),
        // A root that is none.
        ("GET", "/v1/sboms/fleet-os/1.0?root=".into()),
        ("GET", "/v1/sboms/fleet-os/1.0?root=-".into()),
        ("GET", format!("/v1/sboms/fleet-os/1.0?root={upper}")),
        (
            "GET",
            format!("/v1/sboms/fleet-os/1.0?root={ROOT}&root={ROOT}"),
        ),
        // A build time, which no call takes.
        (
            "GET",
            "/v1/sboms/fleet-os/1.0?built_at=2026-11-02T08:00:00Z".into(),
        ),
        // Keys no call takes, or not this one.
        ("GET", "/v1/sboms/fleet-os/1.0?".into()),
        ("GET", "/v1/sboms/fleet-os/1.0?limit=5".into()),
        ("GET", format!("/v1/sboms?root={ROOT}")),
        ("GET", "/v1/sboms?tenant=globex".into()),
        // A limit and a place out of form.
        ("GET", "/v1/sboms?limit=0".into()),
        ("GET", "/v1/sboms?limit=10000".into()),
        ("GET", "/v1/sboms?limit=x".into()),
        ("GET", "/v1/sboms?limit=5&limit=5".into()),
        ("GET", "/v1/sboms?after=fleet-os".into()),
        ("GET", "/v1/sboms?after=fleet-os/1.0".into()),
        ("GET", "/v1/sboms?after=fleet-os/1.0/".into()),
        ("GET", "/v1/sboms?after=fleet-os/1.0/abc".into()),
        ("GET", "/v1/sboms?after=.x/1.0/-".into()),
        ("GET", "/v1/sboms/fleet-os/1.0/findings?limit=0".into()),
        ("GET", "/v1/sboms/fleet-os/1.0/findings?after=CVE-1".into()),
        (
            "GET",
            "/v1/sboms/fleet-os/1.0/findings?after=/openssl".into(),
        ),
        ("GET", "/v1/sboms/fleet-os/1.0/findings?after=CVE-1/".into()),
        (
            "GET",
            "/v1/sboms/fleet-os/1.0/findings?after=CVE-1/%zz".into(),
        ),
        (
            "GET",
            "/v1/sboms/fleet-os/1.0/findings?after=CVE-1/%ff".into(),
        ),
        (
            "GET",
            "/v1/sboms/fleet-os/1.0/findings?built_at=2026-11-02T08:00:00Z".into(),
        ),
    ];
    for (method, path) in &cases {
        assert_eq!(
            h.as_tenant("acme", method, path, "").await,
            (400, json!("malformed request\n")),
            "{method} {path}"
        );
    }
    // None of them asked ClickHouse.
    assert_eq!(h.store.queries.lock().unwrap().len(), queries);
    assert!(h.store.row("acme", ("fleet-os", "1.0", "")).is_some());
    let log = log_text();
    let line = log
        .lines()
        .find(|line| line.contains("malformed call") && line.contains(".fleet"))
        .expect("no line for a malformed call");
    assert!(
        line.contains("acme-operator") && line.contains("sbom.get"),
        "{line}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_listener_serves_its_routes_and_no_other() {
    let h = SbomHarness::start().await;
    let token = h.token("acme", "alice");
    let status = |method: &'static str, path: &'static str| {
        let (h, token) = (&h, &token);
        async move { h.call(Some(token), method, path, "").await.status }
    };
    for path in [
        "/",
        "/v1",
        "/v1/sbom",
        "/v1/sboms/",
        "/v1/sboms/fleet-os",
        "/v1/sboms/fleet-os/",
        "/v1/sboms//1.0",
        "/v1/sboms/fleet-os/1.0/",
        "/v1/sboms/fleet-os/1.0/scan",
        "/v1/sboms/fleet-os/1.0/findings/",
        "/v1/sboms/fleet-os/1.0/findings/CVE-1",
        "/v1/upatches",
        "/v1/trees",
        "/v1/session/",
    ] {
        assert_eq!(status("GET", path).await, 404, "{path}");
    }
    for (method, path) in [
        ("POST", "/v1/sboms"),
        ("PUT", "/v1/sboms"),
        ("DELETE", "/v1/sboms"),
        ("PUT", "/v1/sboms/fleet-os/1.0"),
        ("DELETE", "/v1/sboms/fleet-os/1.0"),
        ("POST", "/v1/sboms/fleet-os/1.0"),
        ("PATCH", "/v1/sboms/fleet-os/1.0"),
        ("PUT", "/v1/sboms/fleet-os/1.0/findings"),
        ("POST", "/v1/sboms/fleet-os/1.0/findings"),
        ("DELETE", "/v1/sboms/fleet-os/1.0/findings"),
        ("POST", "/healthz"),
    ] {
        assert_eq!(status(method, path).await, 405, "{method} {path}");
    }
    // The health check takes no token.
    assert_eq!(h.operators.send("GET", "/healthz", "").await.0, 200);
    assert!(h.store.queries.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_over_its_cap_is_refused() {
    let h = SbomHarness::start().await;
    let token = h.token("acme", "alice");
    let call = |method: &'static str, path: &'static str, body: String| {
        let (h, token) = (&h, &token);
        async move { h.call(Some(token), method, path, body).await }
    };
    let path = "/v1/sboms/fleet-os/1.0";
    // No call takes a body.
    assert_eq!(call("GET", path, "{}".into()).await.status, 413);
    assert_eq!(call("GET", "/v1/sboms", "x".into()).await.status, 413);
    assert_eq!(
        call("GET", "/v1/sboms/fleet-os/1.0/findings", "x".into())
            .await
            .status,
        413
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clickhouse_down() {
    let h = SbomHarness::start().await;
    let path = "/v1/sboms/fleet-os/1.0";
    h.store
        .scan("acme", ("fleet-os", "1.0", ""), "", "pending", 0);
    h.store.down.store(true, Ordering::SeqCst);
    let unavailable = (503, json!("try again later\n"));
    for (method, path, body) in [
        ("GET", "/v1/sboms", String::new()),
        ("GET", path, String::new()),
        ("GET", "/v1/sboms/fleet-os/1.0/findings", String::new()),
    ] {
        assert_eq!(
            h.as_tenant("acme", method, path, body).await,
            unavailable,
            "{method} {path}"
        );
    }
    assert_eq!(h.call(None, "GET", "/v1/sboms", "").await.status, 401);
    assert_eq!(h.operators.send("GET", "/healthz", "").await.0, 200);
    h.store.down.store(false, Ordering::SeqCst);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_the_jobs_did_not_write_is_no_answer() {
    let h = SbomHarness::start().await;
    let unavailable = (503, json!("try again later\n"));
    let sha = sha256(sbom(1).as_bytes());
    for (image, sha, state) in [
        (("fleet-os", "1.0", "not-a-root"), sha.as_str(), "ok"),
        (("fleet-os", ".hidden", ""), sha.as_str(), "ok"),
        (("fleet-os", "1.1", ""), "abc", "ok"),
        (("fleet-os", "1.2", ""), sha.as_str(), "scanning"),
    ] {
        h.store.scan("acme", image, sha, state, START);
    }
    assert_eq!(
        h.as_tenant("acme", "GET", "/v1/sboms", "").await,
        unavailable
    );
    for version in ["1.1", "1.2"] {
        let path = format!("/v1/sboms/fleet-os/{version}");
        assert_eq!(
            h.as_tenant("acme", "GET", &path, "").await,
            unavailable,
            "{version}"
        );
        let findings = format!("{path}/findings");
        assert_eq!(
            h.as_tenant("acme", "GET", &findings, "").await,
            unavailable,
            "{version}"
        );
    }
    assert!(log_text().contains("holds a row the jobs did not write"));
    // Another tenant is not held up by it.
    assert_eq!(h.as_tenant("globex", "GET", "/v1/sboms", "").await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_per_address_limit_holds() {
    let h = SbomHarness::start_with(SbomOptions {
        burst: 3,
        ..SbomOptions::default()
    })
    .await;
    let token = h.token("acme", "alice");
    assert_eq!(
        h.call(Some(&token), "GET", "/v1/sboms", "").await.status,
        200
    );
    assert_eq!(h.call(None, "GET", "/v1/sboms", "").await.status, 401);
    assert_eq!(
        h.call(Some(&token), "GET", "/v1/sboms?x", "").await.status,
        400
    );
    let queries = h.store.queries.lock().unwrap().len();
    let over = h
        .call(Some(&token), "GET", "/v1/sboms/fleet-os/1.0", "")
        .await;
    assert_eq!(
        (over.status, text(&over.body).as_str()),
        (429, "too many requests\n")
    );
    assert_eq!(h.call(None, "GET", "/v1/sboms", "").await.status, 429);
    assert_eq!(h.store.queries.lock().unwrap().len(), queries);
    assert_eq!(h.operators.send("GET", "/healthz", "").await.0, 200);
    assert_eq!(h.operators.send("GET", "/v1/trees", "").await.0, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_classical_client_is_refused() {
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};
    use rustls::version::{TLS12, TLS13};

    let h = SbomHarness::start().await;
    let client = &h.operators;
    let hybrid = client.with_groups(vec![X25519MLKEM768], &[&TLS13]);
    assert!(client.connect(hybrid).await.is_ok());
    let classical = client.with_groups(vec![X25519, SECP256R1], &[&TLS13]);
    assert!(client.connect(classical).await.is_err());
    let old = client.with_groups(vec![X25519MLKEM768, X25519], &[&TLS12]);
    assert!(client.connect(old).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokens_stay_out_of_the_log() {
    let h = SbomHarness::start().await;
    let good = h.token("acme", "logged-operator");
    let expired = h.ed.token(
        "ed",
        &json!({"iss": ISSUER, "aud": AUDIENCE, "iat": START - 7200, "exp": START - 3600,
                "sub": "mallory", "tenant": "acme"}),
    );
    let path = "/v1/sboms/logged-image/3.2.1";
    assert_eq!(h.call(Some(&expired), "GET", path, "").await.status, 401);
    assert_eq!(h.call(None, "GET", "/v1/sboms", "").await.status, 401);
    h.store.down.store(true, Ordering::SeqCst);
    assert_eq!(
        h.call(Some(&good), "GET", "/v1/sboms", "").await.status,
        503
    );

    let log = log_text();
    // A call without a good token names the reason and the peer.
    let unauthorized: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("operator call refused"))
        .collect();
    assert!(
        unauthorized
            .iter()
            .any(|line| line.contains("expired") && line.contains("127.0.0.1"))
    );
    assert!(unauthorized.iter().any(|line| line.contains("no token")));
    // No token, whole or in part, and not the ClickHouse key.
    for token in [&good, &expired] {
        let parts: Vec<&str> = token.split('.').collect();
        assert!(!log.contains(token.as_str()));
        assert!(!log.contains(parts[1]) && !log.contains(parts[2]));
    }
    assert!(!log.contains("s3cret-key"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_listener_stops_on_request() {
    let mut h = SbomHarness::start().await;
    assert_eq!(h.as_tenant("acme", "GET", "/v1/sboms", "").await.0, 200);
    let idle = h.operators.connect(h.operators.hybrid()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(8), h.stop())
        .await
        .unwrap();
    drop(idle);
    assert!(h.operators.connect(h.operators.hybrid()).await.is_err());
}

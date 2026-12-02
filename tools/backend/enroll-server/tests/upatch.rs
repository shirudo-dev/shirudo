// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The upatch service end to end, in-process: its listener behind the
//! TLS front, every call on the catalog, the tokens and the tenants,
//! and a fake ClickHouse that holds the tables.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::upatch::*;
use common::{Replied, log_text};
use enroll_server::upatch::store;
use serde_json::{Value, json};

fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body).into_owned()
}

/// A record as a reply holds it, for a put of upatch_body().
fn record(id: &str, version: &str, seed: u8) -> Value {
    json!({
        "schema": "shirudo.upatch.record/1", "id": id, "package": id, "version": version,
        "reference": reference(id, version), "manifest_digest": digest(seed),
        "fixes": [], "selector": {}, "description": "",
    })
}

/// The entries of a list reply as (id, version), and its `next`.
fn listed(reply: &Value) -> (Vec<(String, String)>, Option<String>) {
    assert_eq!(reply["schema"], "shirudo.upatch.records/1");
    let field = |entry: &Value, name: &str| entry[name].as_str().unwrap().to_string();
    let entries = reply["upatches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            assert!(entry.get("schema").is_none());
            (field(entry, "id"), field(entry, "version"))
        })
        .collect();
    (entries, reply["next"].as_str().map(str::to_string))
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(id, version)| (id.to_string(), version.to_string()))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_call_with_a_good_token() {
    let h = UpatchHarness::start().await;
    let full = json!({
        "schema": "shirudo.upatch.record/1", "id": "xfs-fix", "package": "xfs-fix",
        "version": "1.0.0", "reference": reference("xfs-fix", "1.0.0"),
        "manifest_digest": digest(1), "fixes": ["EXAMPLE-0202", "EXAMPLE-0101"],
        "selector": {"labels": {"role": ["edge"]}, "architecture": ["x86_64"]},
        "description": "Bounds the extent count, \"quoted\" and a \\ too",
    });
    // A put answers the record as the catalog keeps it: the advisories
    // in byte order and the selector's keys too.
    let (status, reply) = h
        .as_tenant("acme", "PUT", "/v1/upatches/xfs-fix", full.to_string())
        .await;
    assert_eq!(status, 200, "{reply}");
    let mut kept = full.clone();
    kept["fixes"] = json!(["EXAMPLE-0101", "EXAMPLE-0202"]);
    assert_eq!(reply, kept);
    assert_eq!(
        reply["selector"].to_string(),
        r#"{"architecture":["x86_64"],"labels":{"role":["edge"]}}"#
    );
    // What a get reads back from the table is the same record.
    let get = |path: &'static str| h.as_tenant("acme", "GET", path, "");
    assert_eq!(get("/v1/upatches/xfs-fix").await, (200, kept.clone()));
    assert_eq!(
        get("/v1/upatches/xfs-fix?version=1.0.0").await,
        (200, kept.clone())
    );
    let missing = (404, json!("not found\n"));
    assert_eq!(get("/v1/upatches/xfs-fix?version=1.0.1").await, missing);
    assert_eq!(get("/v1/upatches/ssl-fix").await, missing);

    // A second version stands beside the first, and a get without a
    // version reads the one put last, whichever is the higher.
    h.put("xfs-fix", "0.9.0", 2).await;
    h.put("ssl-fix", "2.0.0", 3).await;
    assert_eq!(
        get("/v1/upatches/xfs-fix").await,
        (200, record("xfs-fix", "0.9.0", 2))
    );
    assert_eq!(get("/v1/upatches/xfs-fix?version=1.0.0").await.1, kept);
    let (status, reply) = get("/v1/upatches").await;
    assert_eq!(status, 200);
    assert_eq!(
        listed(&reply),
        (
            pairs(&[
                ("ssl-fix", "2.0.0"),
                ("xfs-fix", "0.9.0"),
                ("xfs-fix", "1.0.0")
            ]),
            None
        )
    );
    assert_eq!(reply["upatches"][2], {
        let mut entry = kept.clone();
        entry.as_object_mut().unwrap().remove("schema");
        entry
    });

    // A delete names the version when there are two, and answers what
    // it deleted.
    let delete = |path: &'static str| h.as_tenant("acme", "DELETE", path, "");
    assert_eq!(
        delete("/v1/upatches/xfs-fix").await,
        (409, json!("several versions\n"))
    );
    assert_eq!(delete("/v1/upatches/xfs-fix?version=1.0.1").await, missing);
    assert_eq!(
        delete("/v1/upatches/xfs-fix?version=0.9.0").await,
        (200, record("xfs-fix", "0.9.0", 2))
    );
    assert_eq!(get("/v1/upatches/xfs-fix?version=0.9.0").await, missing);
    assert_eq!(get("/v1/upatches/xfs-fix").await, (200, kept.clone()));
    // With one version left it need not be named.
    assert_eq!(delete("/v1/upatches/xfs-fix").await, (200, kept.clone()));
    assert_eq!(get("/v1/upatches/xfs-fix").await, missing);
    assert_eq!(delete("/v1/upatches/xfs-fix").await, missing);
    assert_eq!(
        listed(&get("/v1/upatches").await.1).0,
        pairs(&[("ssl-fix", "2.0.0")])
    );
    // A deleted version can be put again.
    h.put("xfs-fix", "0.9.0", 2).await;
    assert_eq!(
        get("/v1/upatches/xfs-fix").await,
        (200, record("xfs-fix", "0.9.0", 2))
    );

    // Each change left a line before it was made: who, what and the
    // version, with what a put set.
    let log = h.store.log();
    let actions: Vec<(&str, &str, &str)> = log
        .iter()
        .map(|(_, _, action, _, upatch, value)| {
            (
                action.as_str(),
                upatch.as_str(),
                value["version"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        actions,
        [
            ("catalog.put", "xfs-fix", "1.0.0"),
            ("catalog.put", "xfs-fix", "0.9.0"),
            ("catalog.put", "ssl-fix", "2.0.0"),
            ("catalog.delete", "xfs-fix", "0.9.0"),
            ("catalog.delete", "xfs-fix", "1.0.0"),
            ("catalog.put", "xfs-fix", "0.9.0"),
        ]
    );
    for (tenant, operator, _, tree_id, _, _) in &log {
        assert_eq!(
            (tenant.as_str(), operator.as_str(), tree_id.as_str()),
            ("acme", "acme-operator", "")
        );
    }
    let mut put = kept.clone();
    for gone in ["schema", "id", "package"] {
        put.as_object_mut().unwrap().remove(gone);
    }
    assert_eq!(log[0].5, put);
    assert_eq!(
        log[4].5,
        json!({"version": "1.0.0", "reference": reference("xfs-fix", "1.0.0")})
    );
    // The table has the digest without its prefix and a deleted row
    // with who deleted it.
    let rows = h.store.rows.lock().unwrap();
    let key = (
        "acme".to_string(),
        reference("xfs-fix", "1.0.0"),
        "xfs-fix".to_string(),
    );
    let row = &rows[&key];
    assert_eq!(row.digest, "01".repeat(32));
    assert_eq!(row.fixes, ["EXAMPLE-0101", "EXAMPLE-0202"]);
    assert_eq!(
        row.description,
        "Bounds the extent count, \"quoted\" and a \\ too"
    );
    assert!(row.removed && row.by == "acme-operator");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_that_changes_nothing_writes_nothing() {
    let h = UpatchHarness::start().await;
    let body = || {
        let mut body = upatch_body(&reference("xfs-fix", "1.0.0"), 1);
        body["fixes"] = json!(["B", "A"]);
        body["selector"] = json!({"b": 1, "a": 2});
        body
    };
    let put = |body: Value| h.as_tenant("acme", "PUT", "/v1/upatches/xfs-fix", body.to_string());
    assert_eq!(put(body()).await.0, 200);
    let (writes, lines) = (h.store.count(store::PUT_UPATCH), h.store.log().len());
    // The same record, its advisories and the selector's keys in
    // another order, is the record the catalog holds.
    let mut again = body();
    again["fixes"] = json!(["A", "B"]);
    again["selector"] = json!({"a": 2, "b": 1});
    again["version"] = json!("1.0.0");
    for body in [body(), again] {
        let (status, reply) = put(body).await;
        assert_eq!(status, 200);
        assert_eq!(reply["fixes"], json!(["A", "B"]));
    }
    assert_eq!(h.store.count(store::PUT_UPATCH), writes);
    assert_eq!(h.store.log().len(), lines);

    // Another description, or another manifest, replaces the row under
    // the same reference.
    let mut described = body();
    described["description"] = json!("now with words");
    assert_eq!(put(described.clone()).await.0, 200);
    let mut pushed = described;
    pushed["manifest_digest"] = json!(digest(9));
    let (status, reply) = put(pushed).await;
    assert_eq!(
        (status, &reply["manifest_digest"]),
        (200, &json!(digest(9)))
    );
    assert_eq!(h.store.count(store::PUT_UPATCH), writes + 2);
    assert_eq!(h.store.rows.lock().unwrap().len(), 1);
    let (_, read) = h.as_tenant("acme", "GET", "/v1/upatches/xfs-fix", "").await;
    assert_eq!(read, reply);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_version_of_a_upatch_has_one_reference() {
    let h = UpatchHarness::start().await;
    h.put("xfs-fix", "1.0.0", 1).await;
    // The same upatch at the same version from another repository.
    let moved = format!("oci://{REGISTRY}/acme/mirror/xfs-fix:1.0.0");
    let put = |reference: &str| {
        let body = upatch_body(reference, 1).to_string();
        h.as_tenant("acme", "PUT", "/v1/upatches/xfs-fix", body)
    };
    assert_eq!(
        put(&moved).await,
        (409, json!("the version has another reference\n"))
    );
    assert_eq!(h.store.rows.lock().unwrap().len(), 1);
    assert!(log_text().contains("refused: the version has another reference"));
    // Another version from there is another row, and the first one can
    // move once it is deleted.
    let other = format!("oci://{REGISTRY}/acme/mirror/xfs-fix:1.1.0");
    assert_eq!(put(&other).await.0, 200);
    let (status, _) = h
        .as_tenant("acme", "DELETE", "/v1/upatches/xfs-fix?version=1.0.0", "")
        .await;
    assert_eq!(status, 200);
    let (status, reply) = put(&moved).await;
    assert_eq!(
        (status, reply["reference"].as_str()),
        (200, Some(moved.as_str()))
    );
    // A package may hold two upatches: the id is the entry's.
    let body = upatch_body(&reference("xfs-fix", "1.0.0"), 1).to_string();
    let (status, reply) = h
        .as_tenant("acme", "PUT", "/v1/upatches/xfs-extents", body)
        .await;
    assert_eq!((status, &reply["package"]), (200, &json!("xfs-fix")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_upatch_is_under_its_tenants_namespace() {
    let h = UpatchHarness::start().await;
    let put = |tenant: &'static str, reference: String| {
        let body = upatch_body(&reference, 1).to_string();
        h.as_tenant(tenant, "PUT", "/v1/upatches/xfs-fix", body)
    };
    let outside = (403, json!("outside the tenant's namespace\n"));
    for reference in [
        "oci://other.test/acme/xfs-fix:1.0.0",
        "oci://registry.test:5000/acme/xfs-fix:1.0.0",
        "oci://registry.test/xfs-fix:1.0.0",
        "oci://registry.test/acme2/xfs-fix:1.0.0",
        "oci://registry.test/customers/globex/xfs-fix:1.0.0",
        "oci://registry.test/customers/acme/xfs-fix:1.0.0",
        // The namespace itself is no package of it.
        "oci://registry.test/acme:1.0.0",
    ] {
        assert_eq!(put("acme", reference.into()).await, outside, "{reference}");
    }
    assert!(h.store.queries.lock().unwrap().is_empty());
    assert!(log_text().contains("refused: the reference is outside the tenant's namespace"));
    for (tenant, reference) in [
        ("acme", "oci://registry.test/acme/xfs-fix:1.0.0"),
        (
            "acme",
            "oci://registry.test/acme/upatches/kernel/xfs-fix:1.0.1",
        ),
        (
            "globex",
            "oci://registry.test/customers/globex/xfs-fix:1.0.0",
        ),
    ] {
        assert_eq!(put(tenant, reference.into()).await.0, 200, "{reference}");
    }
    assert_eq!(
        put("globex", "oci://registry.test/acme/xfs-fix:1.0.0".into()).await,
        outside
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_the_policy_does_not_name_has_nothing() {
    let h = UpatchHarness::start().await;
    h.put("xfs-fix", "1.0.0", 1).await;
    let queries = h.store.queries.lock().unwrap().len();
    let body = upatch_body("oci://registry.test/initech/xfs-fix:1.0.0", 1).to_string();
    for (method, path, body) in [
        ("GET", "/v1/upatches", String::new()),
        ("GET", "/v1/upatches/xfs-fix", String::new()),
        ("PUT", "/v1/upatches/xfs-fix", body),
        ("DELETE", "/v1/upatches/xfs-fix", String::new()),
        // Before the form of the call, which says nothing either.
        ("GET", "/v1/upatches?limit=5", String::new()),
        ("PUT", "/v1/upatches/xfs-fix", "{".to_string()),
    ] {
        assert_eq!(
            h.as_tenant("initech", method, path, body).await,
            (404, json!("not found\n")),
            "{method} {path}"
        );
    }
    assert_eq!(h.store.queries.lock().unwrap().len(), queries);
    assert!(log_text().contains("refused: the policy does not name the tenant"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_sees_and_changes_only_its_own_upatches() {
    let h = UpatchHarness::start().await;
    h.put("xfs-fix", "1.0.0", 1).await;
    let theirs = "oci://registry.test/customers/globex/xfs-fix:1.0.0";
    let globex = |method: &'static str, path: &'static str, body: String| {
        h.as_tenant("globex", method, path, body)
    };
    let missing = (404, json!("not found\n"));
    assert_eq!(
        globex("GET", "/v1/upatches/xfs-fix", String::new()).await,
        missing
    );
    assert_eq!(
        globex("DELETE", "/v1/upatches/xfs-fix", String::new()).await,
        missing
    );
    let (_, list) = globex("GET", "/v1/upatches", String::new()).await;
    assert_eq!(listed(&list), (vec![], None));
    // The same id at the same version is another tenant's other row.
    let put = upatch_body(theirs, 7).to_string();
    assert_eq!(globex("PUT", "/v1/upatches/xfs-fix", put).await.0, 200);
    let (_, ours) = h.as_tenant("acme", "GET", "/v1/upatches/xfs-fix", "").await;
    assert_eq!(ours, record("xfs-fix", "1.0.0", 1));
    let (_, read) = globex("GET", "/v1/upatches/xfs-fix", String::new()).await;
    assert_eq!(
        (read["reference"].as_str(), &read["manifest_digest"]),
        (Some(theirs), &json!(digest(7)))
    );
    assert_eq!(
        globex("DELETE", "/v1/upatches/xfs-fix", String::new())
            .await
            .0,
        200
    );
    let (_, list) = h.as_tenant("acme", "GET", "/v1/upatches", "").await;
    assert_eq!(listed(&list).0, pairs(&[("xfs-fix", "1.0.0")]));
    assert_eq!(h.store.rows.lock().unwrap().len(), 2);
}

/// A call's status, its WWW-Authenticate header and its body.
fn refusal(answer: &Replied) -> (u16, String, String) {
    let scheme = answer
        .headers
        .get("www-authenticate")
        .map(|value| value.to_str().unwrap().to_string())
        .unwrap_or_default();
    (answer.status, scheme, text(&answer.body))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_without_a_good_token_is_refused() {
    let h = UpatchHarness::start().await;
    let good = h.claims("acme", "alice");
    let with = |change: fn(&mut Value)| {
        let mut claims = good.clone();
        change(&mut claims);
        claims
    };
    let cases: Vec<(&str, String)> = vec![
        ("malformed", "a.b.c".into()),
        (
            // A token for the tree service is none for this one.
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
    let body = upatch_body(&reference("xfs-fix", "1.0.0"), 1).to_string();
    for (what, token) in &cases {
        let put = h
            .call(Some(token), "PUT", "/v1/upatches/xfs-fix", body.clone())
            .await;
        assert_eq!(refusal(&put), unauthorized, "{what}");
        let get = h.call(Some(token), "GET", "/v1/upatches", "").await;
        assert_eq!(refusal(&get), unauthorized, "{what}");
    }
    assert_eq!(
        refusal(&h.call(None, "DELETE", "/v1/upatches/xfs-fix", "").await),
        unauthorized
    );
    // Nothing was asked of ClickHouse for any of them.
    assert!(h.store.queries.lock().unwrap().is_empty());

    // The token of either key passes, until it expires.
    for token in [h.ed.token("ed", &good), h.ec.token("ec", &good)] {
        assert_eq!(
            h.call(Some(&token), "GET", "/v1/upatches", "").await.status,
            200
        );
    }
    h.clock.store(START + 660, Ordering::SeqCst);
    let late = h.ed.token("ed", &good);
    assert_eq!(
        h.call(Some(&late), "GET", "/v1/upatches", "").await.status,
        401
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clickhouse_down() {
    let h = UpatchHarness::start().await;
    h.put("xfs-fix", "1.0.0", 1).await;
    h.store.down.store(true, Ordering::SeqCst);
    let unavailable = (503, json!("try again later\n"));
    let body = upatch_body(&reference("xfs-fix", "1.1.0"), 2).to_string();
    for (method, path, body) in [
        ("GET", "/v1/upatches", String::new()),
        ("GET", "/v1/upatches/xfs-fix", String::new()),
        ("GET", "/v1/upatches/xfs-fix?version=1.0.0", String::new()),
        ("PUT", "/v1/upatches/xfs-fix", body),
        ("DELETE", "/v1/upatches/xfs-fix", String::new()),
    ] {
        assert_eq!(
            h.as_tenant("acme", method, path, body).await,
            unavailable,
            "{method} {path}"
        );
    }
    // A token and a tenant are still checked first.
    assert_eq!(h.call(None, "GET", "/v1/upatches", "").await.status, 401);
    assert_eq!(
        h.as_tenant("initech", "GET", "/v1/upatches", "").await.0,
        404
    );
    // The health check does not ask ClickHouse.
    assert_eq!(h.operators.send("GET", "/healthz", "").await.0, 200);
    h.store.down.store(false, Ordering::SeqCst);
    assert_eq!(h.as_tenant("acme", "GET", "/v1/upatches", "").await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_that_fails_half_way_is_made_again() {
    let h = UpatchHarness::start().await;
    let put = || {
        let body = upatch_body(&reference("xfs-fix", "1.0.0"), 1).to_string();
        h.as_tenant("acme", "PUT", "/v1/upatches/xfs-fix", body)
    };
    let held = || async {
        h.as_tenant("acme", "GET", "/v1/upatches/xfs-fix", "")
            .await
            .0
    };
    // The log cannot be written: nothing changes.
    *h.store.fail.lock().unwrap() = Some(store::LOG_CHANGE);
    assert_eq!(put().await.0, 503);
    assert_eq!(h.store.count(store::PUT_UPATCH), 0);
    // The log line went in and the row did not.
    *h.store.fail.lock().unwrap() = Some(store::PUT_UPATCH);
    assert_eq!(put().await.0, 503);
    assert_eq!(h.store.log().len(), 1);
    assert_eq!(held().await, 404);
    // Made again, it is logged again and takes effect.
    *h.store.fail.lock().unwrap() = None;
    assert_eq!(put().await.0, 200);
    assert_eq!(h.store.log().len(), 2);
    assert_eq!(held().await, 200);
    // A delete the same way.
    *h.store.fail.lock().unwrap() = Some(store::PUT_UPATCH);
    let delete = || h.as_tenant("acme", "DELETE", "/v1/upatches/xfs-fix", "");
    assert_eq!(delete().await.0, 503);
    assert_eq!(held().await, 200);
    *h.store.fail.lock().unwrap() = None;
    assert_eq!(delete().await.0, 200);
    assert_eq!(held().await, 404);
    let actions: Vec<String> = h.store.log().into_iter().map(|line| line.2).collect();
    assert_eq!(
        actions,
        [
            "catalog.put",
            "catalog.put",
            "catalog.delete",
            "catalog.delete"
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_the_service_did_not_write_is_no_answer() {
    let h = UpatchHarness::start().await;
    h.put("xfs-fix", "1.0.0", 1).await;
    h.put("ssl-fix", "1.0.0", 2).await;
    // Someone inserts a version from another registry scheme, past the
    // service, and a second row for the first one's version.
    let name = |reference: String, id: &str| ("acme".to_string(), reference, id.to_string());
    {
        let mut rows = h.store.rows.lock().unwrap();
        let ssl = rows
            .remove(&name(reference("ssl-fix", "1.0.0"), "ssl-fix"))
            .unwrap();
        rows.insert(
            name("https://registry.test/acme/ssl-fix:1.0.0".into(), "ssl-fix"),
            ssl,
        );
        let xfs = rows[&name(reference("xfs-fix", "1.0.0"), "xfs-fix")].clone();
        rows.insert(
            name(
                format!("oci://{REGISTRY}/acme/mirror/xfs-fix:1.0.0"),
                "xfs-fix",
            ),
            xfs,
        );
    }
    let unavailable = (503, json!("try again later\n"));
    for path in [
        "/v1/upatches/ssl-fix",
        "/v1/upatches",
        "/v1/upatches/xfs-fix?version=1.0.0",
    ] {
        assert_eq!(
            h.as_tenant("acme", "GET", path, "").await,
            unavailable,
            "{path}"
        );
    }
    let log = log_text();
    assert!(log.contains("holds a row the service did not write"));
    assert!(log.contains("holds two rows for one name"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_call_is_refused() {
    let h = UpatchHarness::start().await;
    h.put("xfs-fix", "1.0.0", 1).await;
    let queries = h.store.queries.lock().unwrap().len();
    let good = upatch_body(&reference("xfs-fix", "1.0.0"), 1);
    let with = |key: &str, value: Value| {
        let mut body = good.clone();
        body[key] = value;
        body.to_string()
    };
    let malformed = (400, json!("malformed request\n"));
    let long = "s".repeat(256);
    let cases: Vec<(&str, String, String)> = vec![
        // An id, a version or a place in the list that is not one.
        ("GET", "/v1/upatches/.xfs".into(), String::new()),
        ("GET", "/v1/upatches/a%20b".into(), String::new()),
        ("DELETE", format!("/v1/upatches/{long}"), String::new()),
        ("PUT", "/v1/upatches/.xfs".into(), good.to_string()),
        ("GET", "/v1/upatches/xfs-fix?version=".into(), String::new()),
        (
            "GET",
            "/v1/upatches/xfs-fix?version=1.0%200".into(),
            String::new(),
        ),
        (
            "GET",
            "/v1/upatches/xfs-fix?after=a/1".into(),
            String::new(),
        ),
        ("DELETE", "/v1/upatches/xfs-fix?all=1".into(), String::new()),
        ("GET", "/v1/upatches?after=xfs-fix".into(), String::new()),
        (
            "GET",
            "/v1/upatches?after=xfs-fix/1.0.0&limit=5".into(),
            String::new(),
        ),
        ("GET", "/v1/upatches?version=1.0.0".into(), String::new()),
        // A put takes no query string.
        (
            "PUT",
            "/v1/upatches/xfs-fix?version=1.0.0".into(),
            good.to_string(),
        ),
        // A body that is not a record.
        ("PUT", "/v1/upatches/xfs-fix".into(), String::new()),
        ("PUT", "/v1/upatches/xfs-fix".into(), "{".into()),
        ("PUT", "/v1/upatches/xfs-fix".into(), format!("{good} x")),
        ("PUT", "/v1/upatches/xfs-fix".into(), format!("[{good}]")),
        (
            "PUT",
            "/v1/upatches/xfs-fix".into(),
            with("schema", json!("shirudo.tree.record/1")),
        ),
        (
            "PUT",
            "/v1/upatches/xfs-fix".into(),
            with("id", json!("ssl-fix")),
        ),
        (
            "PUT",
            "/v1/upatches/xfs-fix".into(),
            with("package", json!("ssl-fix")),
        ),
        (
            "PUT",
            "/v1/upatches/xfs-fix".into(),
            with("version", json!("2.0.0")),
        ),
        (
            "PUT",
            "/v1/upatches/xfs-fix".into(),
            with("reference", json!("xfs-fix:1.0.0")),
        ),
        (
            "PUT",
            "/v1/upatches/xfs-fix".into(),
            with("manifest_digest", json!("01".repeat(32))),
        ),
        (
            "PUT",
            "/v1/upatches/xfs-fix".into(),
            with("fixes", json!(["A B"])),
        ),
        (
            "PUT",
            "/v1/upatches/xfs-fix".into(),
            with("fixes", json!(["A", "A"])),
        ),
        (
            "PUT",
            "/v1/upatches/xfs-fix".into(),
            with("selector", json!([])),
        ),
        (
            "PUT",
            "/v1/upatches/xfs-fix".into(),
            with("description", json!("two\nlines")),
        ),
        (
            "PUT",
            "/v1/upatches/xfs-fix".into(),
            with("tenant", json!("globex")),
        ),
    ];
    for (method, path, body) in cases {
        assert_eq!(
            h.as_tenant("acme", method, &path, body.clone()).await,
            malformed,
            "{method} {path} {body}"
        );
    }
    // None of them reached ClickHouse, and the reason is in the log
    // alone.
    assert_eq!(h.store.queries.lock().unwrap().len(), queries);
    let log = log_text();
    assert!(log.contains("malformed call"));
    assert!(log.contains("fixes names an advisory twice"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_listener_serves_its_routes_and_no_other() {
    let h = UpatchHarness::start().await;
    let token = h.token("acme", "alice");
    let status = |method: &'static str, path: &'static str| {
        let (h, token) = (&h, &token);
        async move { h.call(Some(token), method, path, "").await.status }
    };
    for path in [
        "/",
        "/v1",
        "/v1/upatches/",
        "/v1/upatches/a/b",
        "/v1/trees",
        "/v1/tree",
    ] {
        assert_eq!(status("GET", path).await, 404, "{path}");
    }
    for (method, path) in [
        ("POST", "/v1/upatches"),
        ("DELETE", "/v1/upatches"),
        ("POST", "/v1/upatches/xfs-fix"),
        ("PATCH", "/v1/upatches/xfs-fix"),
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
    let h = UpatchHarness::start().await;
    let token = h.token("acme", "alice");
    // A record of 16 KiB, and a call that takes no body.
    let record = upatch_body(&reference("xfs-fix", "1.0.0"), 1).to_string();
    let padded = format!("{record}{}", " ".repeat(16 * 1024));
    let call = |method: &'static str, body: String| {
        let (h, token) = (&h, &token);
        async move {
            h.call(Some(token), method, "/v1/upatches/xfs-fix", body)
                .await
                .status
        }
    };
    assert_eq!(call("PUT", padded[..16 * 1024].to_string()).await, 200);
    assert_eq!(call("PUT", padded[..16 * 1024 + 1].to_string()).await, 413);
    assert_eq!(call("GET", "{}".to_string()).await, 413);
    assert_eq!(call("DELETE", record).await, 413);
    assert_eq!(call("GET", String::new()).await, 200);

    // The largest record the form allows fits in a body and in a row.
    let advisories: Vec<String> = (0..16)
        .map(|n| format!("{n:02}{}", "A".repeat(253)))
        .collect();
    let largest = json!({
        "schema": "shirudo.upatch.record/1",
        "reference": reference("xfs-fix", "2.0.0"),
        "manifest_digest": digest(2),
        "fixes": advisories,
        "selector": {"labels": {"role": ["r".repeat(1024 - 24)]}},
        "description": "d".repeat(1024),
    });
    assert!(largest.to_string().len() < 16 * 1024);
    let (status, reply) = h
        .as_tenant("acme", "PUT", "/v1/upatches/xfs-fix", largest.to_string())
        .await;
    assert_eq!(status, 200, "{reply}");
    let (status, read) = h
        .as_tenant("acme", "GET", "/v1/upatches/xfs-fix?version=2.0.0", "")
        .await;
    assert_eq!((status, &read), (200, &reply));
    assert_eq!(read["selector"].to_string().len(), 1024);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_is_cut_and_goes_on_after_its_last_version() {
    let h = UpatchHarness::start().await;
    // 70 versions of one upatch and one of another: 71 entries.
    for n in 0..70u8 {
        h.put("xfs-fix", &format!("1.0.{n:02}"), n).await;
    }
    h.put("ssl-fix", "1.0.0", 99).await;
    let list = |path: String| {
        let h = &h;
        async move {
            let (status, reply) = h.as_tenant("acme", "GET", &path, "").await;
            assert_eq!(status, 200, "{reply}");
            listed(&reply)
        }
    };
    let (first, next) = list("/v1/upatches".into()).await;
    assert_eq!(first.len(), 64);
    assert_eq!(first[0], ("ssl-fix".to_string(), "1.0.0".to_string()));
    assert_eq!(first[63], ("xfs-fix".to_string(), "1.0.62".to_string()));
    assert_eq!(next.as_deref(), Some("xfs-fix/1.0.62"));
    let (rest, next) = list(format!("/v1/upatches?after={}", next.unwrap())).await;
    assert_eq!(rest.len(), 7);
    assert_eq!(rest[6].1, "1.0.69");
    assert_eq!(next, None);
    // After the last entry there is nothing, and a place need not be
    // an entry.
    assert_eq!(
        list("/v1/upatches?after=xfs-fix/1.0.69".into()).await,
        (vec![], None)
    );
    let (some, _) = list("/v1/upatches?after=xfs-fix/1.0.665".into()).await;
    assert_eq!(some.len(), 3);
    // A list of exactly as many entries as a reply holds has no next.
    for n in 63..70u8 {
        let path = format!("/v1/upatches/xfs-fix?version=1.0.{n:02}");
        assert_eq!(h.as_tenant("acme", "DELETE", &path, "").await.0, 200);
    }
    let (all, next) = list("/v1/upatches".into()).await;
    assert_eq!((all.len(), next), (64, None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_per_address_limit_holds() {
    let h = UpatchHarness::start_with(UpatchOptions {
        burst: 3,
        ..UpatchOptions::default()
    })
    .await;
    let token = h.token("acme", "alice");
    // A call without a token counts as well, and a malformed one.
    assert_eq!(
        h.call(Some(&token), "GET", "/v1/upatches", "").await.status,
        200
    );
    assert_eq!(h.call(None, "GET", "/v1/upatches", "").await.status, 401);
    assert_eq!(
        h.call(Some(&token), "GET", "/v1/upatches?x", "")
            .await
            .status,
        400
    );
    let queries = h.store.queries.lock().unwrap().len();
    let over = h.call(Some(&token), "GET", "/v1/upatches", "").await;
    assert_eq!(
        (over.status, text(&over.body).as_str()),
        (429, "too many requests\n")
    );
    assert_eq!(h.call(None, "GET", "/v1/upatches", "").await.status, 429);
    assert_eq!(h.store.queries.lock().unwrap().len(), queries);
    // The health check is not a call, and a path the listener does not
    // have is turned away before it is counted.
    assert_eq!(h.operators.send("GET", "/healthz", "").await.0, 200);
    assert_eq!(h.operators.send("GET", "/v1/trees", "").await.0, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_classical_client_is_refused() {
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};
    use rustls::version::{TLS12, TLS13};

    let h = UpatchHarness::start().await;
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
    let h = UpatchHarness::start().await;
    let good = h.token("acme", "logged-operator");
    let expired = h.ed.token(
        "ed",
        &json!({"iss": ISSUER, "aud": AUDIENCE, "iat": START - 7200, "exp": START - 3600,
                "sub": "mallory", "tenant": "acme"}),
    );
    let put = upatch_body(&reference("logged-upatch", "3.2.1"), 1).to_string();
    let path = "/v1/upatches/logged-upatch";
    assert_eq!(
        h.call(Some(&good), "PUT", path, put.clone()).await.status,
        200
    );
    assert_eq!(h.call(Some(&expired), "PUT", path, put).await.status, 401);
    assert_eq!(h.call(None, "GET", "/v1/upatches", "").await.status, 401);
    h.store.down.store(true, Ordering::SeqCst);
    assert_eq!(
        h.call(Some(&good), "GET", "/v1/upatches", "").await.status,
        503
    );

    let log = log_text();
    // An accepted write names the tenant, the operator and the change.
    let changed = log
        .lines()
        .find(|line| line.contains("changed") && line.contains("logged-upatch"))
        .expect("no line for the write");
    for part in ["acme", "logged-operator", "catalog.put", "3.2.1"] {
        assert!(changed.contains(part), "{changed}");
    }
    // A refused call names the reason and the peer.
    let refused: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("operator call refused"))
        .collect();
    assert!(
        refused
            .iter()
            .any(|line| line.contains("expired") && line.contains("127.0.0.1"))
    );
    assert!(refused.iter().any(|line| line.contains("no token")));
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
    let mut h = UpatchHarness::start().await;
    assert_eq!(h.as_tenant("acme", "GET", "/v1/upatches", "").await.0, 200);
    // An idle connection does not hold the service up.
    let idle = h.operators.connect(h.operators.hybrid()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(8), h.stop())
        .await
        .unwrap();
    drop(idle);
    assert!(h.operators.connect(h.operators.hybrid()).await.is_err());
}

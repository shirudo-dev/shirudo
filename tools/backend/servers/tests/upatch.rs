// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The upatch service end to end, in-process: its listener behind the
//! TLS front, every call on the catalog and on the trees it publishes,
//! the tokens and the tenants, a fake ClickHouse that holds the tables,
//! and the stub shirudo with a directory for a registry.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use backend_servers::upatch;
use common::upatch::*;
use common::{log_text, refusal, text};
use serde_json::{Value, json};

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
    let (writes, lines) = (h.store.count(upatch::PUT_UPATCH), h.store.log().len());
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
    assert_eq!(h.store.count(upatch::PUT_UPATCH), writes);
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
    assert_eq!(h.store.count(upatch::PUT_UPATCH), writes + 2);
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
        ("GET", "/v1/upatches?limit=0", String::new()),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_says_who_a_token_speaks_for() {
    let h = UpatchHarness::start().await;
    let token = h.token("acme", "alice");
    let (status, session) = h
        .call(Some(&token), "GET", "/v1/session", "")
        .await
        .json_or_text();
    assert_eq!(status, 200);
    assert_eq!(
        session,
        json!({"schema": "shirudo.session/1", "tenant": "acme", "operator": "alice",
               "audience": "shirudo-upatch", "expires": START + 600})
    );
    // A tenant the policy does not name has a session and no records.
    let stranger = h.token("stranger", "bob");
    let session = h.call(Some(&stranger), "GET", "/v1/session", "").await;
    assert_eq!(session.json_or_text().1["tenant"], "stranger");
    let list = h.call(Some(&stranger), "GET", "/v1/upatches", "").await;
    assert_eq!(list.status, 404);
    // It takes no query string and no other method, and no token is
    // no session.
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
    // The answer is in the token: ClickHouse is not asked.
    assert!(h.store.queries.lock().unwrap().is_empty());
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
        let session = h.call(Some(token), "GET", "/v1/session", "").await;
        assert_eq!(refusal(&session), unauthorized, "{what}");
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
    *h.store.fail.lock().unwrap() = Some(upatch::LOG_CHANGE);
    assert_eq!(put().await.0, 503);
    assert_eq!(h.store.count(upatch::PUT_UPATCH), 0);
    // The log line went in and the row did not.
    *h.store.fail.lock().unwrap() = Some(upatch::PUT_UPATCH);
    assert_eq!(put().await.0, 503);
    assert_eq!(h.store.log().len(), 1);
    assert_eq!(held().await, 404);
    // Made again, it is logged again and takes effect.
    *h.store.fail.lock().unwrap() = None;
    assert_eq!(put().await.0, 200);
    assert_eq!(h.store.log().len(), 2);
    assert_eq!(held().await, 200);
    // A delete the same way.
    *h.store.fail.lock().unwrap() = Some(upatch::PUT_UPATCH);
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
            "/v1/upatches?after=xfs-fix/1.0.0&limit=0".into(),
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
        "/v1/session/",
        "/v1/sessions",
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
    for (method, length) in [("PUT", 16 * 1024 + 1), ("GET", 1), ("DELETE", 1)] {
        let reply = h
            .operators
            .declared(&token, method, "/v1/upatches/xfs-fix", length)
            .await;
        assert!(reply.starts_with("HTTP/1.1 413 "), "{method}: {reply}");
    }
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
async fn the_policy_sets_where_each_list_is_cut() {
    let h = UpatchHarness::start_with(UpatchOptions {
        lists: (2, 1),
        ..UpatchOptions::default()
    })
    .await;
    for n in 0..3u8 {
        h.put("xfs-fix", &format!("1.0.{n}"), n).await;
    }
    let (_, head) = h.as_tenant("acme", "GET", "/v1/upatches", "").await;
    let (first, next) = listed(&head);
    assert_eq!(first.len(), 2);
    assert_eq!(next.as_deref(), Some("xfs-fix/1.0.1"));
    let (_, rest) = h
        .as_tenant("acme", "GET", "/v1/upatches?after=xfs-fix/1.0.1", "")
        .await;
    let (rest, next) = listed(&rest);
    assert_eq!(rest, pairs(&[("xfs-fix", "1.0.2")]));
    assert_eq!(next, None);

    h.create("qa-enforce", &[]).await;
    h.create("qa-observe", &[]).await;
    let (_, head) = h.as_tenant("acme", "GET", "/v1/publications", "").await;
    assert_eq!(head["publications"].as_array().unwrap().len(), 1);
    assert_eq!(head["publications"][0]["tree_id"], "qa-enforce");
    assert_eq!(head["next"], "qa-enforce");
    let (_, rest) = h
        .as_tenant("acme", "GET", "/v1/publications?after=qa-enforce", "")
        .await;
    assert_eq!(rest["publications"][0]["tree_id"], "qa-observe");
    assert!(rest.get("next").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_asks_for_fewer_entries_and_never_gets_more() {
    let h = UpatchHarness::start_with(UpatchOptions {
        lists: (3, 2),
        ..UpatchOptions::default()
    })
    .await;
    for n in 0..4u8 {
        h.put("xfs-fix", &format!("1.0.{n}"), n).await;
    }
    let list = |path: &'static str| {
        let h = &h;
        async move {
            let (status, reply) = h.as_tenant("acme", "GET", path, "").await;
            assert_eq!(status, 200, "{path}: {reply}");
            listed(&reply)
        }
    };
    let (one, next) = list("/v1/upatches?limit=1").await;
    assert_eq!(one, pairs(&[("xfs-fix", "1.0.0")]));
    assert_eq!(next.as_deref(), Some("xfs-fix/1.0.0"));
    let (two, next) = list("/v1/upatches?limit=2&after=xfs-fix/1.0.0").await;
    assert_eq!(two, pairs(&[("xfs-fix", "1.0.1"), ("xfs-fix", "1.0.2")]));
    assert_eq!(next.as_deref(), Some("xfs-fix/1.0.2"));
    let (last, next) = list("/v1/upatches?after=xfs-fix/1.0.2&limit=2").await;
    assert_eq!((last.len(), next), (1, None));
    // More than the policy lets an answer hold is what the policy lets.
    let (capped, next) = list("/v1/upatches?limit=9999").await;
    assert_eq!(capped.len(), 3);
    assert_eq!(next.as_deref(), Some("xfs-fix/1.0.2"));

    for tree in ["qa-a", "qa-b", "qa-c"] {
        h.create(tree, &[]).await;
    }
    let (_, one) = h
        .as_tenant("acme", "GET", "/v1/publications?limit=1", "")
        .await;
    assert_eq!(one["publications"].as_array().unwrap().len(), 1);
    assert_eq!(one["next"], "qa-a");
    let (_, capped) = h
        .as_tenant("acme", "GET", "/v1/publications?limit=50&after=qa-a", "")
        .await;
    assert_eq!(capped["publications"].as_array().unwrap().len(), 2);
    assert!(capped.get("next").is_none());
    for bad in [
        "limit=0",
        "limit=1&limit=1",
        "limit=one",
        "version=1.0.0&limit=1",
    ] {
        for list in ["upatches", "publications"] {
            let path = format!("/v1/{list}?{bad}");
            let (status, _) = h.as_tenant("acme", "GET", &path, "").await;
            assert_eq!(status, 400, "{path}");
        }
    }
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

/// A publication as a reply names one the service published.
fn published(tree_id: &str, accepts: &[&str], generation: u64, digest: &str) -> Value {
    json!({
        "schema": "shirudo.upatch.publication/1", "tree_id": tree_id,
        "endpoint": endpoint(tree_id), "reference": "stable", "accepts": accepts,
        "generation": generation, "head_seq": generation - 1, "manifest_digest": digest,
        "upatches": [],
    })
}

/// The reply to a upatch added to or deleted from a tree.
fn change(tree_id: &str, upatch: &str, version: &str, op: &str, seq: u64, digest: &str) -> Value {
    json!({
        "schema": "shirudo.upatch.change/1", "tree_id": tree_id, "upatch": upatch,
        "version": version, "op": op, "seq": seq, "generation": seq + 1,
        "manifest_digest": digest,
    })
}

/// The actions of the rows about a tree, with the upatch of each.
fn actions(h: &UpatchHarness, tree_id: &str) -> Vec<(String, String)> {
    h.steps(tree_id)
        .into_iter()
        .map(|(_, action, upatch, _)| (action, upatch))
        .collect()
}

fn steps(list: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs(list)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tree_is_published_and_extended() {
    let h = UpatchHarness::start().await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.publish("ssl-fix", "2.0.0", 2).await;
    let keys = h.keys_dir("acme");
    let (keys, tree) = (keys.display(), endpoint("fleet-main"));

    // A tree without operations, which accepts the nodes of two others.
    let created = h.create("fleet-main", &["qa-base", "Fleet_1"]).await;
    let first = h.held("fleet-main");
    assert_eq!(
        created,
        published("fleet-main", &["Fleet_1", "qa-base"], 1, &first)
    );
    assert_eq!(
        h.commands(),
        [format!(
            "create {tree} --tree-id=fleet-main --keys-dir={keys} \
             --accept-from=Fleet_1 --accept-from=qa-base"
        )]
    );
    // Where the tree is, in the tree service's table, put by the caller.
    let name = ("acme".to_string(), "fleet-main".to_string());
    let record = h.store.trees.trees.lock().unwrap()[&name].clone();
    assert_eq!(record.values, [tree.clone(), "stable".to_string()]);
    assert_eq!(
        (record.removed, record.by.as_str()),
        (false, "acme-operator")
    );
    assert_eq!(
        h.store.trees.log(),
        [(
            "acme".to_string(),
            "acme-operator".to_string(),
            "tree.put".to_string(),
            "fleet-main".to_string(),
            json!({"endpoint": tree, "reference": "stable"}).to_string()
        )]
    );

    // A upatch goes in as one operation on the publication before it.
    let (status, added) = h.add("fleet-main", "xfs-fix").await;
    let second = h.held("fleet-main");
    assert_eq!(status, 200, "{added}");
    assert_eq!(
        added,
        change("fleet-main", "xfs-fix", "1.0.0", "add", 1, &second)
    );
    assert_eq!(
        h.publishes()[1],
        format!(
            "append {} --package-digest={} {tree} --tree-id=fleet-main --entry=xfs-fix \
             --parent-digest={first} --keys-dir={keys}",
            reference("xfs-fix", "1.0.0"),
            digest(1)
        )
    );
    let (status, added) = h
        .as_tenant(
            "acme",
            "PUT",
            "/v1/publications/fleet-main/upatches/ssl-fix",
            append_body(Some("2.0.0")),
        )
        .await;
    let third = h.held("fleet-main");
    assert_eq!(
        (status, added),
        (
            200,
            change("fleet-main", "ssl-fix", "2.0.0", "add", 2, &third)
        )
    );

    // What the service knows of the tree, without a command.
    let commands = h.commands().len();
    let get = || h.as_tenant("acme", "GET", "/v1/publications/fleet-main", "");
    let (status, read) = get().await;
    let mut holds = published("fleet-main", &["Fleet_1", "qa-base"], 3, &third);
    holds["upatches"] = json!([
        {"id": "ssl-fix", "version": "2.0.0", "reference": reference("ssl-fix", "2.0.0"), "seq": 2},
        {"id": "xfs-fix", "version": "1.0.0", "reference": reference("xfs-fix", "1.0.0"), "seq": 1},
    ]);
    assert_eq!((status, &read), (200, &holds));
    let (status, list) = h.as_tenant("acme", "GET", "/v1/publications", "").await;
    assert_eq!(
        (status, list),
        (
            200,
            json!({"schema": "shirudo.upatch.publications/1", "publications": [
                {"tree_id": "fleet-main", "endpoint": tree, "reference": "stable"}]})
        )
    );
    assert_eq!(h.commands().len(), commands);

    // A delete is an operation made from the package the add was.
    let (status, deleted) = h.remove("fleet-main", "xfs-fix").await;
    let fourth = h.held("fleet-main");
    assert_eq!(
        (status, deleted),
        (
            200,
            change("fleet-main", "xfs-fix", "1.0.0", "delete", 3, &fourth)
        )
    );
    assert_eq!(
        h.publishes()[3],
        format!(
            "append {} --package-digest={} {tree} --tree-id=fleet-main --entry=xfs-fix \
             --parent-digest={third} --keys-dir={keys} --op=delete",
            reference("xfs-fix", "1.0.0"),
            digest(1)
        )
    );
    let (_, read) = get().await;
    assert_eq!(
        (&read["generation"], &read["head_seq"]),
        (&json!(4), &json!(3))
    );
    assert_eq!(read["upatches"].as_array().unwrap().len(), 1);
    assert_eq!(read["upatches"][0]["id"], "ssl-fix");
    // A deleted upatch goes in again, as a new operation.
    let (status, again) = h.add("fleet-main", "xfs-fix").await;
    assert_eq!((status, &again["seq"]), (200, &json!(4)));

    // Each change is two rows: what was to be published, with the
    // publication it extends, and what the registry then held.
    assert_eq!(
        actions(&h, "fleet-main"),
        steps(&[
            ("tree.create", ""),
            ("tree.create.done", ""),
            ("upatch.add", "xfs-fix"),
            ("upatch.add.done", "xfs-fix"),
            ("upatch.add", "ssl-fix"),
            ("upatch.add.done", "ssl-fix"),
            ("upatch.delete", "xfs-fix"),
            ("upatch.delete.done", "xfs-fix"),
            ("upatch.add", "xfs-fix"),
            ("upatch.add.done", "xfs-fix"),
        ])
    );
    let rows = h.steps("fleet-main");
    assert!(rows.iter().all(|row| row.0 == "acme-operator"));
    assert_eq!(
        rows[0].3,
        json!({"endpoint": tree, "accepts": ["Fleet_1", "qa-base"]})
    );
    assert_eq!(
        rows[1].3,
        json!({"endpoint": tree, "accepts": ["Fleet_1", "qa-base"],
               "published": {"manifest_digest": first, "generation": 1, "head_seq": 0}})
    );
    let entry = json!({"version": "1.0.0", "reference": reference("xfs-fix", "1.0.0"),
                       "package_digest": digest(1), "parent": first});
    assert_eq!(rows[2].3, entry);
    let mut done = entry.clone();
    done["published"] = json!({"manifest_digest": second, "generation": 2, "head_seq": 1});
    assert_eq!(rows[3].3, done);
    assert_eq!(rows[6].3["parent"], json!(third));
    // The log names each change with its sequence number.
    // The tests share one log, and no other has a tree of this name.
    let log = log_text();
    let line = log
        .lines()
        .find(|line| line.contains("upatch.delete") && line.contains("fleet-main"))
        .expect("no line for the delete");
    for part in ["changed", "acme-operator", "xfs-fix", "1.0.0", "seq=3"] {
        assert!(line.contains(part), "{line}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_made_again_changes_nothing() {
    let h = UpatchHarness::start().await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    let created = h.create("qa-observe", &["qa-base"]).await;
    let (_, added) = h.add("qa-observe", "xfs-fix").await;
    let (commands, rows) = (h.publishes().len(), h.store.log().len());
    let records = h.store.trees.log().len();

    // The tree again, as it was created, and the upatch at its version.
    let again = h.create("qa-observe", &["qa-base"]).await;
    assert_eq!(again["accepts"], created["accepts"]);
    assert_eq!(again["generation"], 2);
    assert_eq!(again["upatches"][0]["id"], "xfs-fix");
    assert_eq!(h.add("qa-observe", "xfs-fix").await, (200, added.clone()));
    let named = h.as_tenant(
        "acme",
        "PUT",
        "/v1/publications/qa-observe/upatches/xfs-fix",
        append_body(Some("1.0.0")),
    );
    assert_eq!(named.await, (200, added));
    assert_eq!(h.publishes().len(), commands);
    assert_eq!(h.store.log().len(), rows);
    assert_eq!(h.store.trees.log().len(), records);

    // A tree that accepts other trees is another publication, and the
    // service changes what a tree accepts with no operation.
    let put = |accepts: &'static [&'static str]| {
        h.as_tenant(
            "acme",
            "PUT",
            "/v1/publications/qa-observe",
            publication_body(accepts),
        )
    };
    let refused = (409, json!("the publication accepts other trees\n"));
    assert_eq!(put(&[]).await, refused);
    assert_eq!(put(&["qa-base", "qa-canary"]).await, refused);
    assert_eq!(h.publishes().len(), commands);

    // Another version of a upatch the tree holds is refused: a node
    // cannot load a second upatch under a name it has loaded.
    h.publish("xfs-fix", "1.1.0", 3).await;
    assert_eq!(
        h.add("qa-observe", "xfs-fix").await,
        (409, json!("in the tree at another version\n"))
    );
    assert_eq!(h.publishes().len(), commands);
    // Deleted, the upatch goes in at the version put last.
    assert_eq!(h.remove("qa-observe", "xfs-fix").await.0, 200);
    let (status, added) = h.add("qa-observe", "xfs-fix").await;
    assert_eq!((status, &added["version"]), (200, &json!("1.1.0")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_takes_the_package_the_add_took() {
    let h = UpatchHarness::start().await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.create("qa-observe", &[]).await;
    assert_eq!(h.add("qa-observe", "xfs-fix").await.0, 200);
    // The catalog moves on: a newer version, and the manifest of the
    // one in the tree pushed again.
    h.publish("xfs-fix", "1.1.0", 2).await;
    h.put("xfs-fix", "1.0.0", 9).await;
    // A version a tree holds is not deleted from the catalog.
    let delete = || h.as_tenant("acme", "DELETE", "/v1/upatches/xfs-fix?version=1.0.0", "");
    assert_eq!(delete().await, (409, json!("in a tree\n")));
    let other = h.as_tenant("acme", "DELETE", "/v1/upatches/xfs-fix?version=1.1.0", "");
    assert_eq!(other.await.0, 200);

    let (status, deleted) = h.remove("qa-observe", "xfs-fix").await;
    assert_eq!((status, &deleted["version"]), (200, &json!("1.0.0")));
    let command = h.commands().pop().unwrap();
    assert!(
        command.starts_with(&format!(
            "append {} --package-digest={} ",
            reference("xfs-fix", "1.0.0"),
            digest(1)
        )) && command.ends_with("--op=delete"),
        "{command}"
    );
    // Out of every tree, the version leaves the catalog.
    assert_eq!(delete().await.0, 200);
    // A upatch no tree holds, and one the tree does not hold.
    let missing = (404, json!("not found\n"));
    assert_eq!(h.remove("qa-observe", "xfs-fix").await, missing);
    assert_eq!(h.remove("qa-observe", "ssl-fix").await, missing);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_tree_does_not_take() {
    let h = UpatchHarness::start().await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.create("qa-observe", &[]).await;
    let commands = h.publishes().len();
    let missing = (404, json!("not found\n"));
    // A upatch the catalog lacks, a version it lacks, a tree the
    // service did not publish.
    assert_eq!(h.add("qa-observe", "ssl-fix").await, missing);
    let versioned = h.as_tenant(
        "acme",
        "PUT",
        "/v1/publications/qa-observe/upatches/xfs-fix",
        append_body(Some("9.9.9")),
    );
    assert_eq!(versioned.await, missing);
    assert_eq!(h.add("qa-enforce", "xfs-fix").await, missing);
    assert_eq!(h.remove("qa-enforce", "xfs-fix").await, missing);
    let get = h.as_tenant("acme", "GET", "/v1/publications/qa-enforce", "");
    assert_eq!(get.await, missing);
    assert_eq!(h.publishes().len(), commands);

    // A record of the catalog the registry does not bear out: no such
    // package, another manifest, or a package without that entry. The
    // command refuses, nothing is published and the log says why.
    h.put("ghost", "1.0.0", 4).await;
    h.push(&reference("moved", "1.0.0"), 5, &["moved"]);
    h.put("moved", "1.0.0", 6).await;
    h.push(&reference("bundle", "1.0.0"), 7, &["one", "two"]);
    let body = upatch_body(&reference("bundle", "1.0.0"), 7).to_string();
    let (status, _) = h.as_tenant("acme", "PUT", "/v1/upatches/three", body).await;
    assert_eq!(status, 200);
    let before = h.held("qa-observe");
    let refused = (409, json!("not published\n"));
    for upatch in ["ghost", "moved", "three"] {
        assert_eq!(h.add("qa-observe", upatch).await, refused, "{upatch}");
    }
    assert_eq!(h.held("qa-observe"), before);
    let log = log_text();
    assert!(log.contains("the command failed"));
    assert!(log.contains("cannot fetch oci://registry.test/acme/ghost:1.0.0"));
    assert!(log.contains("has no [upatches.tree] entry three"));
    assert_eq!(
        actions(&h, "qa-observe")[2..],
        steps(&[
            ("upatch.add", "ghost"),
            ("upatch.add.failed", "ghost"),
            ("upatch.add", "moved"),
            ("upatch.add.failed", "moved"),
            ("upatch.add", "three"),
            ("upatch.add.failed", "three"),
        ])
    );
    // The tree is none the worse: its next change extends what it held.
    let (status, added) = h.add("qa-observe", "xfs-fix").await;
    assert_eq!((status, &added["seq"]), (200, &json!(1)));
    // An entry of a package is a upatch under the entry's id.
    let body = upatch_body(&reference("bundle", "1.0.0"), 7).to_string();
    let (status, _) = h.as_tenant("acme", "PUT", "/v1/upatches/two", body).await;
    assert_eq!(status, 200);
    let (status, added) = h.add("qa-observe", "two").await;
    assert_eq!((status, &added["seq"]), (200, &json!(2)));
    assert!(h.commands().pop().unwrap().contains(" --entry=two "));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tree_record_elsewhere_stays() {
    let h = UpatchHarness::start().await;
    // The tenant publishes a tree of that name by hand, and told the
    // tree service where.
    let by_hand = |reference: &str, endpoint: String| common::tree::Row {
        values: vec![endpoint, reference.to_string()],
        removed: false,
        by: "alice".into(),
    };
    let name = |tree: &str| ("acme".to_string(), tree.to_string());
    {
        let mut trees = h.store.trees.trees.lock().unwrap();
        let elsewhere = format!("oci://{REGISTRY}/acme/by-hand/fleet-base");
        trees.insert(name("fleet-base"), by_hand("stable", elsewhere));
        trees.insert(name("fleet-tag"), by_hand("v2", endpoint("fleet-tag")));
        trees.insert(name("Fleet_1"), by_hand("stable", endpoint("Fleet_1")));
    }
    let refused = (409, json!("a tree record of that name is elsewhere\n"));
    let missing = (404, json!("not found\n"));
    for tree in ["fleet-base", "fleet-tag"] {
        let path = format!("/v1/publications/{tree}");
        let put = h.as_tenant("acme", "PUT", &path, publication_body(&[]));
        assert_eq!(put.await, refused, "{tree}");
        // It is no publication of the service's.
        assert_eq!(h.as_tenant("acme", "GET", &path, "").await, missing);
        assert_eq!(h.as_tenant("acme", "DELETE", &path, "").await, missing);
        assert_eq!(h.add(tree, "xfs-fix").await, missing);
    }
    assert!(h.commands().is_empty());
    assert!(h.store.log().is_empty());
    // A list has the trees at the place of their own name alone.
    h.create("qa-observe", &[]).await;
    let (_, list) = h.as_tenant("acme", "GET", "/v1/publications", "").await;
    let listed: Vec<&str> = list["publications"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tree| tree["tree_id"].as_str().unwrap())
        .collect();
    assert_eq!(listed, ["Fleet_1", "qa-observe"]);
    // A record under the tenant's trees that the service did not
    // publish has no more than its place, and takes no upatch.
    let (status, read) = h
        .as_tenant("acme", "GET", "/v1/publications/qa-observe", "")
        .await;
    assert_eq!((status, read.as_object().unwrap().len()), (200, 9));
    h.store.changes.lock().unwrap().clear();
    let (status, read) = h
        .as_tenant("acme", "GET", "/v1/publications/qa-observe", "")
        .await;
    assert_eq!(
        (status, read),
        (
            200,
            json!({"schema": "shirudo.upatch.publication/1", "tree_id": "qa-observe",
                   "endpoint": endpoint("qa-observe"), "reference": "stable"})
        )
    );
    h.publish("xfs-fix", "1.0.0", 1).await;
    assert_eq!(
        h.add("qa-observe", "xfs-fix").await,
        (409, json!("the service did not publish the tree\n"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_publication_is_forgotten_and_found_again() {
    let h = UpatchHarness::start().await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.create("qa-observe", &["qa-base"]).await;
    assert_eq!(h.add("qa-observe", "xfs-fix").await.0, 200);
    let held = h.held("qa-observe");
    let path = "/v1/publications/qa-observe";
    let name = ("acme".to_string(), "qa-observe".to_string());

    // A tree a group follows is not forgotten.
    let group = common::tree::Row {
        values: vec!["qa-observe".into()],
        removed: false,
        by: "alice".into(),
    };
    let prod = ("acme".to_string(), "prod".to_string());
    h.store
        .trees
        .groups
        .lock()
        .unwrap()
        .insert(prod.clone(), group);
    assert_eq!(
        h.as_tenant("acme", "DELETE", path, "").await,
        (409, json!("in use\n"))
    );
    h.store.trees.groups.lock().unwrap().remove(&prod);

    // Forgotten, the record is gone and the registry is as it was.
    let commands = h.commands().len();
    let (status, gone) = h.as_tenant("acme", "DELETE", path, "").await;
    assert_eq!(
        (status, gone),
        (
            200,
            json!({"schema": "shirudo.upatch.publication/1", "tree_id": "qa-observe",
                   "endpoint": endpoint("qa-observe"), "reference": "stable"})
        )
    );
    assert!(h.store.trees.trees.lock().unwrap()[&name].removed);
    assert_eq!(h.held("qa-observe"), held);
    let missing = (404, json!("not found\n"));
    assert_eq!(h.as_tenant("acme", "GET", path, "").await, missing);
    assert_eq!(h.as_tenant("acme", "DELETE", path, "").await, missing);
    assert_eq!(h.add("qa-observe", "xfs-fix").await, missing);
    let (_, list) = h.as_tenant("acme", "GET", "/v1/publications", "").await;
    assert_eq!(list["publications"], json!([]));

    // Created again, it is the tree the service knows, with its upatch:
    // nothing is published.
    let again = h.create("qa-observe", &["qa-base"]).await;
    assert_eq!(
        (&again["generation"], &again["manifest_digest"]),
        (&json!(2), &json!(held))
    );
    assert_eq!(again["upatches"][0]["id"], "xfs-fix");
    assert!(!h.store.trees.trees.lock().unwrap()[&name].removed);
    assert_eq!(h.commands().len(), commands);
    let actions: Vec<String> = h.store.trees.log().into_iter().map(|row| row.2).collect();
    assert_eq!(actions, ["tree.put", "tree.delete", "tree.put"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tree_found_in_the_registry() {
    let h = UpatchHarness::start().await;
    let keys = format!("--keys-dir={}", h.keys_dir("acme").display());
    // A create whose command is killed after its push: the tree that is
    // there is the one asked for.
    h.stub("STUB_TREE_AFTER=create");
    let created = h.create("qa-observe", &["qa-base"]).await;
    h.stub("");
    assert_eq!(
        created,
        published("qa-observe", &["qa-base"], 1, &h.held("qa-observe"))
    );
    assert_eq!(
        actions(&h, "qa-observe"),
        steps(&[("tree.create", ""), ("tree.create.done", "")])
    );
    let commands: Vec<String> = h
        .commands()
        .iter()
        .map(|line| line.split(' ').next().unwrap().to_string())
        .collect();
    assert_eq!(commands, ["create", "show"]);

    // A tree of that name made by hand, as the call asks for it, is
    // taken too. One that accepts other trees, has an operation or is
    // another tree is not, and nothing is written over it.
    let by_hand = |tree: &str, id: &str, accept: &str| {
        let mut args = vec!["bpm", "tree", "create"];
        let (place, id) = (endpoint(tree), format!("--tree-id={id}"));
        args.extend([place.as_str(), id.as_str(), keys.as_str()]);
        let accept = format!("--accept-from={accept}");
        if !accept.ends_with('=') {
            args.push(&accept);
        }
        h.by_hand(&args).expect("the stub refused")
    };
    by_hand("same", "same", "qa-base");
    by_hand("accepting", "accepting", "qa-canary");
    by_hand("named", "another", "");
    by_hand("grown", "grown", "");
    h.push(&reference("xfs-fix", "1.0.0"), 1, &["xfs-fix"]);
    let grown = h.held("grown");
    h.by_hand(&[
        "bpm",
        "tree",
        "append",
        &reference("xfs-fix", "1.0.0"),
        &format!("--package-digest={}", digest(1)),
        &endpoint("grown"),
        "--tree-id=grown",
        "--entry=xfs-fix",
        &format!("--parent-digest={grown}"),
        &keys,
    ])
    .expect("the stub refused");
    let put = |tree: &'static str, accepts: &'static [&'static str]| {
        let h = &h;
        let path = format!("/v1/publications/{tree}");
        async move {
            h.as_tenant("acme", "PUT", &path, publication_body(accepts))
                .await
        }
    };
    let (status, same) = put("same", &["qa-base"]).await;
    assert_eq!((status, &same["generation"]), (200, &json!(1)));
    let refused = (409, json!("the repository holds another publication\n"));
    for (tree, accepts) in [
        ("accepting", &["qa-base"][..]),
        ("accepting", &[]),
        ("named", &[]),
        ("grown", &[]),
    ] {
        let held = h.held(tree);
        assert_eq!(put(tree, accepts).await, refused, "{tree}");
        assert_eq!(h.held(tree), held);
        let name = ("acme".to_string(), tree.to_string());
        assert!(!h.store.trees.trees.lock().unwrap().contains_key(&name));
    }
    assert_eq!(
        actions(&h, "grown"),
        steps(&[("tree.create", ""), ("tree.create.failed", "")])
    );
    // A tree another key signed cannot be read: the registry is not
    // told apart from one that is away.
    let other = format!("--keys-dir={}", h.keys_dir("globex").display());
    h.by_hand(&[
        "bpm",
        "tree",
        "create",
        &endpoint("foreign"),
        "--tree-id=foreign",
        &other,
    ])
    .expect("the stub refused");
    assert_eq!(put("foreign", &[]).await, (503, json!("try again later\n")));
    assert!(log_text().contains("Key was rejected by service"));
    // Its row stays open, and the call can be made again.
    assert_eq!(actions(&h, "foreign"), steps(&[("tree.create", "")]));
    assert_eq!(put("foreign", &[]).await.0, 503);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_publish_whose_end_the_service_did_not_see() {
    let h = UpatchHarness::start().await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.publish("ssl-fix", "1.0.0", 2).await;
    h.create("qa-observe", &[]).await;
    let first = h.held("qa-observe");

    // The command is killed after its push: the registry says what
    // became of the change.
    h.stub("STUB_TREE_AFTER=append");
    let (status, added) = h.add("qa-observe", "xfs-fix").await;
    let second = h.held("qa-observe");
    assert_ne!(first, second);
    assert_eq!(
        (status, added),
        (
            200,
            change("qa-observe", "xfs-fix", "1.0.0", "add", 1, &second)
        )
    );

    // The command is killed after its push, and the registry, asked
    // once before the change, cannot be asked what became of it: the
    // change stays open.
    h.stub("STUB_TREE_AFTER=append\nSTUB_TREE_FAIL=show\nSTUB_TREE_SPARE=1");
    let unavailable = (503, json!("try again later\n"));
    assert_eq!(h.add("qa-observe", "ssl-fix").await, unavailable);
    let third = h.held("qa-observe");
    assert_ne!(second, third);
    assert_eq!(actions(&h, "qa-observe").last().unwrap().0, "upatch.add");
    // While it is, what the service says of the tree is what it knew.
    let (_, read) = h
        .as_tenant("acme", "GET", "/v1/publications/qa-observe", "")
        .await;
    assert_eq!(read["manifest_digest"], json!(second));
    // Another change while the registry is away settles nothing.
    h.stub("STUB_TREE_FAIL=show");
    assert_eq!(h.remove("qa-observe", "xfs-fix").await, unavailable);
    assert_eq!(h.held("qa-observe"), third);

    // The registry is back: the next change finds the open one
    // published, records it, and goes on from there.
    h.stub("");
    let (status, deleted) = h.remove("qa-observe", "xfs-fix").await;
    let fourth = h.held("qa-observe");
    assert_eq!(
        (status, deleted),
        (
            200,
            change("qa-observe", "xfs-fix", "1.0.0", "delete", 3, &fourth)
        )
    );
    assert_eq!(
        actions(&h, "qa-observe")[4..],
        steps(&[
            ("upatch.add", "ssl-fix"),
            ("upatch.add.done", "ssl-fix"),
            ("upatch.delete", "xfs-fix"),
            ("upatch.delete.done", "xfs-fix"),
        ])
    );
    let rows = h.steps("qa-observe");
    assert_eq!(
        rows[5].3["published"],
        json!({"manifest_digest": third, "generation": 3, "head_seq": 2})
    );
    assert_eq!(rows[6].3["parent"], json!(third));
    // The same call again finds the upatch in the tree.
    let (status, again) = h.add("qa-observe", "ssl-fix").await;
    assert_eq!((status, &again["seq"]), (200, &json!(2)));

    // A command that fails before it publishes, with the registry
    // away, leaves a change open that the next one finds unpublished.
    h.stub("STUB_TREE_FAIL=append");
    assert_eq!(
        h.add("qa-observe", "xfs-fix").await,
        (409, json!("not published\n"))
    );
    assert_eq!(h.held("qa-observe"), fourth);
    assert_eq!(
        actions(&h, "qa-observe").last().unwrap().0,
        "upatch.add.failed"
    );
    h.stub("");
    let (status, added) = h.add("qa-observe", "xfs-fix").await;
    assert_eq!((status, &added["seq"]), (200, &json!(4)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tree_changed_outside_the_service() {
    let h = UpatchHarness::start().await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.publish("ssl-fix", "1.0.0", 2).await;
    h.create("qa-observe", &[]).await;
    assert_eq!(h.add("qa-observe", "xfs-fix").await.0, 200);
    // An operator appends by hand, with the tenant's key.
    let held = h.held("qa-observe");
    let keys = format!("--keys-dir={}", h.keys_dir("acme").display());
    h.by_hand(&[
        "bpm",
        "tree",
        "append",
        &reference("ssl-fix", "1.0.0"),
        &format!("--package-digest={}", digest(2)),
        &endpoint("qa-observe"),
        "--tree-id=qa-observe",
        "--entry=ssl-fix",
        &format!("--parent-digest={held}"),
        &keys,
    ])
    .expect("the stub refused");
    let by_hand = h.held("qa-observe");

    // The service reads the tree's reference before a change and signs
    // nothing on a publication it did not make: no command publishes,
    // and no row is written.
    let (publishes, rows) = (h.publishes().len(), h.steps("qa-observe").len());
    let moved = (409, json!("the tree was changed outside the service\n"));
    assert_eq!(h.remove("qa-observe", "xfs-fix").await, moved);
    assert_eq!(h.held("qa-observe"), by_hand);
    // From then on the tree takes no change through the service, not
    // the one that was made by hand either: what the registry holds of
    // that upatch is not from a package the service chose.
    assert_eq!(h.add("qa-observe", "ssl-fix").await, moved);
    assert_eq!(h.remove("qa-observe", "ssl-fix").await, moved);
    assert_eq!(h.publishes().len(), publishes);
    assert_eq!(h.steps("qa-observe").len(), rows);
    assert!(log_text().contains("refused: the tree was changed outside the service"));
    // It says what it knew, and other trees are as they were.
    let (status, read) = h
        .as_tenant("acme", "GET", "/v1/publications/qa-observe", "")
        .await;
    assert_eq!((status, &read["manifest_digest"]), (200, &json!(held)));
    h.create("qa-enforce", &["qa-observe"]).await;
    assert_eq!(h.add("qa-enforce", "ssl-fix").await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_tenant_has_its_trees_and_its_key() {
    let h = UpatchHarness::start().await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.create("qa-observe", &[]).await;
    assert_eq!(h.add("qa-observe", "xfs-fix").await.0, 200);

    // Another tenant has no such tree, and none of that upatch.
    let globex = |method: &'static str, path: &'static str, body: String| {
        h.as_tenant("globex", method, path, body)
    };
    let missing = (404, json!("not found\n"));
    let entry = "/v1/publications/qa-observe/upatches/xfs-fix";
    assert_eq!(
        globex("GET", "/v1/publications/qa-observe", String::new()).await,
        missing
    );
    assert_eq!(
        globex("DELETE", "/v1/publications/qa-observe", String::new()).await,
        missing
    );
    assert_eq!(globex("PUT", entry, append_body(None)).await, missing);
    assert_eq!(globex("DELETE", entry, String::new()).await, missing);
    let (_, list) = globex("GET", "/v1/publications", String::new()).await;
    assert_eq!(list["publications"], json!([]));

    // Its tree of the same name is another tree: at its own place in
    // the registry, signed with its own key, with its own upatches.
    let (status, theirs) =
        globex("PUT", "/v1/publications/qa-observe", publication_body(&[])).await;
    let place = format!("oci://{REGISTRY}/customers/globex/trees/qa-observe");
    assert_eq!((status, &theirs["endpoint"]), (200, &json!(place)));
    assert_eq!(theirs["upatches"], json!([]));
    let command = h.commands().pop().unwrap();
    let keys = h.keys_dir("globex");
    assert_eq!(
        command,
        format!(
            "create {place} --tree-id=qa-observe --keys-dir={}",
            keys.display()
        )
    );
    assert_eq!(globex("PUT", entry, append_body(None)).await, missing);
    let ours = h.as_tenant("acme", "GET", "/v1/publications/qa-observe", "");
    assert_eq!(ours.await.1["upatches"][0]["id"], "xfs-fix");
    let rows = h.store.log();
    assert!(
        rows.iter()
            .any(|row| row.0 == "globex" && row.2 == "tree.create.done")
    );
    assert!(
        !rows
            .iter()
            .any(|row| row.0 == "globex" && row.4 == "xfs-fix")
    );
    // A tenant the policy does not name publishes nothing.
    let commands = h.commands().len();
    for (method, path, body) in [
        ("PUT", "/v1/publications/qa-observe", publication_body(&[])),
        ("GET", "/v1/publications", String::new()),
        ("PUT", entry, append_body(None)),
        ("DELETE", entry, String::new()),
    ] {
        assert_eq!(h.as_tenant("initech", method, path, body).await, missing);
    }
    assert_eq!(h.commands().len(), commands);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_change_to_a_tree_at_a_time() {
    let h = Arc::new(UpatchHarness::start().await);
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.publish("ssl-fix", "1.0.0", 2).await;
    h.create("qa-observe", &[]).await;
    h.create("qa-enforce", &[]).await;
    assert_eq!(h.add("qa-enforce", "ssl-fix").await.0, 200);

    // A publish that takes a while.
    h.stub("STUB_TREE_SLEEP=2\nSTUB_TREE_SLOW=append");
    let slow = tokio::spawn({
        let h = h.clone();
        async move { h.add("qa-observe", "xfs-fix").await }
    });
    let started = h.commands().len();
    for _ in 0..200 {
        if h.commands().len() > started {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(h.commands().len() > started, "the publish did not start");

    // Meanwhile every change that may publish is turned away, on any
    // tree and by any tenant, and so is a delete from the catalog.
    let busy = (429, json!("a publish is running\n"));
    assert_eq!(h.add("qa-enforce", "xfs-fix").await, busy);
    assert_eq!(h.remove("qa-enforce", "ssl-fix").await, busy);
    let create = h.as_tenant(
        "globex",
        "PUT",
        "/v1/publications/qa-observe",
        publication_body(&[]),
    );
    assert_eq!(create.await, busy);
    let forget = h.as_tenant("acme", "DELETE", "/v1/publications/qa-enforce", "");
    assert_eq!(forget.await, busy);
    let delete = h.as_tenant("acme", "DELETE", "/v1/upatches/ssl-fix", "");
    assert_eq!(delete.await, busy);
    // What reads, and a put into the catalog, goes on.
    for path in [
        "/v1/publications",
        "/v1/publications/qa-observe",
        "/v1/upatches",
    ] {
        assert_eq!(h.as_tenant("acme", "GET", path, "").await.0, 200, "{path}");
    }
    h.put("web-fix", "1.0.0", 3).await;

    let (status, added) = slow.await.unwrap();
    assert_eq!((status, &added["seq"]), (200, &json!(1)));
    h.stub("");
    assert_eq!(h.add("qa-enforce", "xfs-fix").await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_that_takes_too_long_is_ended() {
    let h = UpatchHarness::start_with(UpatchOptions {
        command_timeout: Duration::from_millis(1500),
        ..UpatchOptions::default()
    })
    .await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.create("qa-observe", &[]).await;
    let held = h.held("qa-observe");
    // The append is ended before it publishes, and the registry says
    // so.
    h.stub("STUB_TREE_SLEEP=20\nSTUB_TREE_SLOW=append");
    let started = std::time::Instant::now();
    assert_eq!(
        h.add("qa-observe", "xfs-fix").await,
        (409, json!("not published\n"))
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(h.held("qa-observe"), held);
    assert!(log_text().contains("the command timed out"));
    // A registry that takes too long is one that cannot be asked, and
    // nothing is signed without asking it.
    h.stub("STUB_TREE_SLEEP=20\nSTUB_TREE_SLOW=show");
    let publishes = h.publishes().len();
    assert_eq!(
        h.add("qa-observe", "xfs-fix").await,
        (503, json!("try again later\n"))
    );
    assert_eq!(h.publishes().len(), publishes);
    h.stub("");
    let (status, added) = h.add("qa-observe", "xfs-fix").await;
    assert_eq!((status, &added["seq"]), (200, &json!(1)));
    assert_eq!(
        actions(&h, "qa-observe")[2..],
        steps(&[
            ("upatch.add", "xfs-fix"),
            ("upatch.add.failed", "xfs-fix"),
            ("upatch.add", "xfs-fix"),
            ("upatch.add.done", "xfs-fix"),
        ])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_call_about_a_tree_is_refused() {
    let h = UpatchHarness::start().await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.create("qa-observe", &[]).await;
    let (commands, queries) = (h.commands().len(), h.store.queries.lock().unwrap().len());
    let malformed = (400, json!("malformed request\n"));
    let long = "t".repeat(64);
    let good = publication_body(&[]);
    let entry = "/v1/publications/qa-observe/upatches/xfs-fix";
    let cases: Vec<(&str, String, String)> = vec![
        // A name that is none of a publication, or of a upatch.
        ("PUT", "/v1/publications/Qa".into(), good.clone()),
        ("PUT", "/v1/publications/qa--observe".into(), good.clone()),
        ("PUT", "/v1/publications/qa-".into(), good.clone()),
        ("GET", format!("/v1/publications/{long}"), String::new()),
        ("DELETE", "/v1/publications/a%20b".into(), String::new()),
        (
            "PUT",
            "/v1/publications/Qa/upatches/xfs-fix".into(),
            append_body(None),
        ),
        (
            "PUT",
            "/v1/publications/qa-observe/upatches/.xfs".into(),
            append_body(None),
        ),
        (
            "DELETE",
            "/v1/publications/qa-observe/upatches/a%20b".into(),
            String::new(),
        ),
        // A query string where none is taken, and one that is not one.
        (
            "PUT",
            "/v1/publications/qa-observe?force=1".into(),
            good.clone(),
        ),
        (
            "GET",
            "/v1/publications/qa-observe?walk=1".into(),
            String::new(),
        ),
        (
            "DELETE",
            "/v1/publications/qa-observe?registry=1".into(),
            String::new(),
        ),
        ("PUT", format!("{entry}?version=1.0.0"), append_body(None)),
        ("DELETE", format!("{entry}?version=1.0.0"), String::new()),
        ("GET", "/v1/publications?after=".into(), String::new()),
        ("GET", "/v1/publications?after=a/b".into(), String::new()),
        ("GET", "/v1/publications?limit=0".into(), String::new()),
        // A body that is not the call's.
        ("PUT", "/v1/publications/qa-observe".into(), String::new()),
        (
            "PUT",
            "/v1/publications/qa-observe".into(),
            append_body(None),
        ),
        (
            "PUT",
            "/v1/publications/qa-observe".into(),
            json!({"schema": "shirudo.upatch.publication/1", "tree_id": "qa-enforce"}).to_string(),
        ),
        (
            "PUT",
            "/v1/publications/qa-observe".into(),
            json!({"schema": "shirudo.upatch.publication/1", "accepts": ["qa-observe"]})
                .to_string(),
        ),
        (
            "PUT",
            "/v1/publications/qa-observe".into(),
            json!({"schema": "shirudo.upatch.publication/1", "accepts": ["a", "a"]}).to_string(),
        ),
        (
            "PUT",
            "/v1/publications/qa-observe".into(),
            json!({"schema": "shirudo.upatch.publication/1", "endpoint": "oci://r/t"}).to_string(),
        ),
        ("PUT", entry.into(), String::new()),
        ("PUT", entry.into(), good.clone()),
        ("PUT", entry.into(), append_body(Some("1.0 0"))),
        (
            "PUT",
            entry.into(),
            json!({"schema": "shirudo.upatch.append/1", "op": "delete"}).to_string(),
        ),
    ];
    for (method, path, body) in cases {
        assert_eq!(
            h.as_tenant("acme", method, &path, body.clone()).await,
            malformed,
            "{method} {path} {body}"
        );
    }
    // None of them ran a command or reached ClickHouse.
    assert_eq!(h.commands().len(), commands);
    assert_eq!(h.store.queries.lock().unwrap().len(), queries);
    // A body over its cap, and a path or a method the listener lacks.
    let padded = format!("{good}{}", " ".repeat(4096));
    let token = h.token("acme", "alice");
    let status = |method: &'static str, path: &'static str, body: String| {
        let (h, token) = (&h, &token);
        async move { h.call(Some(token), method, path, body).await.status }
    };
    assert_eq!(
        status("PUT", "/v1/publications/qa-observe", padded[..4096].into()).await,
        200
    );
    assert_eq!(
        status("PUT", "/v1/publications/qa-observe", padded[..4097].into()).await,
        413
    );
    assert_eq!(status("DELETE", entry, "{}".into()).await, 413);
    assert_eq!(status("GET", entry, String::new()).await, 405);
    assert_eq!(status("POST", "/v1/publications", String::new()).await, 405);
    assert_eq!(
        status("GET", "/v1/publications/qa-observe/upatches", String::new()).await,
        404
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tree_without_clickhouse_or_with_rows_of_another_hand() {
    let h = UpatchHarness::start().await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.create("qa-observe", &[]).await;
    let held = h.held("qa-observe");
    let (commands, publishes) = (h.commands().len(), h.publishes().len());
    let unavailable = (503, json!("try again later\n"));
    let entry = "/v1/publications/qa-observe/upatches/xfs-fix";
    let calls = || {
        [
            ("GET", "/v1/publications", String::new()),
            ("GET", "/v1/publications/qa-observe", String::new()),
            ("PUT", "/v1/publications/qa-observe", publication_body(&[])),
            ("PUT", "/v1/publications/qa-enforce", publication_body(&[])),
            ("DELETE", "/v1/publications/qa-observe", String::new()),
            ("PUT", entry, append_body(None)),
            ("DELETE", entry, String::new()),
        ]
    };
    h.store.down.store(true, Ordering::SeqCst);
    for (method, path, body) in calls() {
        assert_eq!(
            h.as_tenant("acme", method, path, body).await,
            unavailable,
            "{method} {path}"
        );
    }
    assert_eq!(h.commands().len(), commands);
    h.store.down.store(false, Ordering::SeqCst);
    // Nothing is signed for a change whose first row cannot be written.
    *h.store.fail.lock().unwrap() = Some(upatch::LOG_CHANGE);
    assert_eq!(h.add("qa-observe", "xfs-fix").await, unavailable);
    let create = h.as_tenant(
        "acme",
        "PUT",
        "/v1/publications/qa-enforce",
        publication_body(&[]),
    );
    assert_eq!(create.await, unavailable);
    *h.store.fail.lock().unwrap() = None;
    assert_eq!(h.publishes().len(), publishes);
    assert_eq!(h.held("qa-observe"), held);

    // A row about the tree that the service did not write: it answers
    // nothing from it and signs nothing on it.
    let put_by_hand = |action: &str, value: Value| {
        h.store.changes.lock().unwrap().push(json!({
            "tenant": "acme", "operator": "by hand", "action": action,
            "tree_id": "qa-observe", "upatch": "xfs-fix", "value": value.to_string(),
        }));
    };
    put_by_hand(
        "upatch.add.done",
        json!({"version": "1.0.0", "reference": reference("xfs-fix", "1.0.0"),
               "package_digest": digest(1), "parent": "sha256:00",
               "published": {"manifest_digest": held, "generation": 2, "head_seq": 1}}),
    );
    for (method, path, body) in calls()
        .into_iter()
        .filter(|call| call.1.contains("qa-observe"))
    {
        if method == "DELETE" && !path.contains("/upatches/") {
            continue;
        }
        assert_eq!(
            h.as_tenant("acme", method, path, body).await,
            unavailable,
            "{method} {path}"
        );
    }
    assert!(log_text().contains("shirudo.upatch_changes holds a row the service did not write"));
    assert_eq!(h.publishes().len(), publishes);
    // A row in its form that names a package of another tenant, which
    // a delete would be made from.
    h.store.changes.lock().unwrap().pop();
    put_by_hand(
        "upatch.add.done",
        json!({"version": "1.0.0",
               "reference": "oci://registry.test/customers/globex/xfs-fix:1.0.0",
               "package_digest": digest(1), "parent": held,
               "published": {"manifest_digest": held, "generation": 2, "head_seq": 1}}),
    );
    assert_eq!(h.remove("qa-observe", "xfs-fix").await, unavailable);
    let get = h.as_tenant("acme", "GET", "/v1/publications/qa-observe", "");
    assert_eq!(get.await, unavailable);
    assert_eq!(h.publishes().len(), publishes);
    // A catalog whose tree rows cannot be read keeps its versions.
    h.store.changes.lock().unwrap().pop();
    put_by_hand("upatch.add.done", json!({"version": "1.0.0"}));
    assert_eq!(
        h.as_tenant("acme", "GET", "/v1/upatches/xfs-fix", "")
            .await
            .0,
        200
    );
    assert_eq!(h.add("qa-observe", "xfs-fix").await, unavailable);
}

/// What the service says of a tree of a tenant.
async fn tree_of(h: &UpatchHarness, tenant: &str, tree_id: &str) -> Value {
    let path = format!("/v1/publications/{tree_id}");
    let (status, reply) = h.as_tenant(tenant, "GET", &path, "").await;
    assert_eq!(status, 200, "{tree_id}: {reply}");
    reply
}

/// Where a merged tree of acme stands: its generation, its head and
/// whether its last merge failed.
async fn merged_at(h: &UpatchHarness, tree_id: &str) -> (u64, u64, bool) {
    let tree = tree_of(h, "acme", tree_id).await;
    assert_eq!(tree.get("upatches"), None, "{tree}");
    (
        tree["generation"].as_u64().unwrap(),
        tree["head_seq"].as_u64().unwrap(),
        tree.get("merge_failed") == Some(&json!(true)),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merged_tree_takes_what_its_sources_publish() {
    let h = UpatchHarness::start().await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.publish("ssl-fix", "2.0.0", 2).await;
    h.publish("net-fix", "3.0.0", 3).await;
    h.create("fleet-base", &[]).await;
    h.create("fleet-net", &[]).await;
    assert_eq!(h.add("fleet-base", "xfs-fix").await.0, 200);
    let keys = h.keys_dir("acme");
    let (keys, tree) = (keys.display(), endpoint("fleet-all"));
    let before = h.commands().len();

    // Created with its sources at the tenant's own places, in byte
    // order, and merged at once: fleet-base holds an operation.
    let created = h
        .create_merged("fleet-all", &["fleet-net", "fleet-base"])
        .await;
    let held = h.held("fleet-all");
    assert_eq!(
        created,
        json!({
            "schema": "shirudo.upatch.publication/1", "tree_id": "fleet-all",
            "endpoint": tree, "reference": "stable", "accepts": [],
            "merge_from": ["fleet-base", "fleet-net"],
            "generation": 2, "head_seq": 1, "manifest_digest": held,
        })
    );
    let commands = h.commands();
    assert_eq!(
        commands[before],
        format!(
            "create {tree} --tree-id=fleet-all --keys-dir={keys} --merge-from={}#fleet-base \
             --merge-from={}#fleet-net",
            endpoint("fleet-base"),
            endpoint("fleet-net")
        )
    );
    let merge = &commands[before + 1];
    assert!(
        merge.starts_with(&format!(
            "merge {tree} --tree-id=fleet-all --parent-digest=sha256:"
        )) && merge.ends_with(&format!(" --keys-dir={keys}")),
        "{merge}"
    );
    assert_eq!(
        actions(&h, "fleet-all"),
        steps(&[
            ("tree.create", ""),
            ("tree.create.done", ""),
            ("tree.merge", ""),
            ("tree.merge.done", ""),
        ])
    );
    let rows = h.steps("fleet-all");
    assert_eq!(rows[1].3["merge_from"], json!(["fleet-base", "fleet-net"]));
    assert_eq!(
        rows[3].3["published"],
        json!({"manifest_digest": held, "generation": 2, "head_seq": 1})
    );
    assert_eq!(rows[3].0, "acme-operator");

    // A change to a source is copied right after it, an add and a
    // delete alike, and the reply is the change's own.
    let (status, added) = h.add("fleet-net", "ssl-fix").await;
    assert_eq!(
        (status, &added),
        (
            200,
            &change(
                "fleet-net",
                "ssl-fix",
                "2.0.0",
                "add",
                1,
                &h.held("fleet-net")
            )
        )
    );
    assert_eq!(merged_at(&h, "fleet-all").await, (3, 2, false));
    assert_eq!(h.remove("fleet-base", "xfs-fix").await.0, 200);
    assert_eq!(merged_at(&h, "fleet-all").await, (4, 3, false));

    // The same put again changes nothing and merges nothing new;
    // other sources are another tree.
    let again = h
        .create_merged("fleet-all", &["fleet-base", "fleet-net"])
        .await;
    assert_eq!(again["manifest_digest"], json!(h.held("fleet-all")));
    assert_eq!(again["head_seq"], 3);
    let path = "/v1/publications/fleet-all";
    for other in [merged_body(&["fleet-base"]), publication_body(&[])] {
        assert_eq!(
            h.as_tenant("acme", "PUT", path, other).await,
            (409, json!("the publication merges other trees\n"))
        );
    }

    // It takes no upatch from an operator.
    let refused = (
        409,
        json!("a merged tree takes its upatches from the trees it merges\n"),
    );
    let publishes = h.publishes().len();
    assert_eq!(h.add("fleet-all", "net-fix").await, refused);
    assert_eq!(h.remove("fleet-all", "ssl-fix").await, refused);
    assert_eq!(h.publishes().len(), publishes);

    // A tree that merges a merged tree gets what reaches that one.
    let top = h.create_merged("fleet-top", &["fleet-all"]).await;
    assert_eq!(
        (&top["generation"], &top["head_seq"]),
        (&json!(2), &json!(3))
    );
    assert_eq!(h.add("fleet-base", "net-fix").await.0, 200);
    assert_eq!(merged_at(&h, "fleet-all").await, (5, 4, false));
    assert_eq!(merged_at(&h, "fleet-top").await, (3, 4, false));

    // A source stays where the service finds it.
    for source in ["fleet-base", "fleet-all"] {
        let path = format!("/v1/publications/{source}");
        assert_eq!(
            h.as_tenant("acme", "DELETE", &path, "").await,
            (409, json!("a merged tree takes its operations from it\n"))
        );
    }
    // A tree nothing merges goes, and a source goes after it.
    let gone = h.as_tenant("acme", "DELETE", "/v1/publications/fleet-top", "");
    assert_eq!(gone.await.0, 200);
    let gone = h.as_tenant("acme", "DELETE", "/v1/publications/fleet-all", "");
    assert_eq!(gone.await.0, 200);
    let gone = h.as_tenant("acme", "DELETE", "/v1/publications/fleet-base", "");
    assert_eq!(gone.await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merge_that_fails_leaves_the_change_published() {
    let h = UpatchHarness::start().await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.publish("ssl-fix", "2.0.0", 2).await;
    h.publish("net-fix", "3.0.0", 3).await;
    h.create("fleet-base", &[]).await;
    h.create("fleet-net", &[]).await;
    h.create_merged("fleet-all", &["fleet-base", "fleet-net"])
        .await;
    assert_eq!(h.add("fleet-base", "xfs-fix").await.0, 200);
    assert_eq!(merged_at(&h, "fleet-all").await, (2, 1, false));

    // Two sources cannot both hold an upatch name. The second add is
    // the operator's to make in its own tree, and is made; the merged
    // tree keeps what it held and says its merge failed.
    let (status, added) = h.add("fleet-net", "xfs-fix").await;
    assert_eq!((status, &added["seq"]), (200, &json!(1)));
    let held = h.held("fleet-all");
    assert_eq!(merged_at(&h, "fleet-all").await, (2, 1, true));
    let rows = h.steps("fleet-all");
    let last = &rows[rows.len() - 1];
    assert_eq!(last.1, "tree.merge.failed");
    assert_eq!(last.3, json!({ "parent": held }));
    assert!(
        log_text().contains("bpm tree merge: tree fleet-net publishes add of xfs-fix at seq 1")
    );

    // The tree that holds the name deletes it, and the merge copies
    // the delete and then the other tree's add.
    assert_eq!(h.remove("fleet-base", "xfs-fix").await.0, 200);
    assert_eq!(merged_at(&h, "fleet-all").await, (3, 3, false));

    // A merge the command does not make: the change is made, and a
    // put of the merged tree runs the merge again.
    h.stub("STUB_TREE_FAIL=merge");
    assert_eq!(h.add("fleet-base", "ssl-fix").await.0, 200);
    assert_eq!(merged_at(&h, "fleet-all").await, (3, 3, true));
    h.stub("");
    let put = h
        .create_merged("fleet-all", &["fleet-base", "fleet-net"])
        .await;
    assert_eq!(
        (&put["generation"], &put["head_seq"]),
        (&json!(4), &json!(4))
    );
    assert_eq!(put.get("merge_failed"), None);

    // A merge that published and was ended before it said so is found
    // in the registry.
    h.stub("STUB_TREE_AFTER=merge");
    assert_eq!(h.add("fleet-net", "net-fix").await.0, 200);
    h.stub("");
    assert_eq!(merged_at(&h, "fleet-all").await, (5, 5, false));
    let rows = h.steps("fleet-all");
    assert_eq!(rows[rows.len() - 1].1, "tree.merge.done");
    assert_eq!(
        rows[rows.len() - 1].3["published"]["manifest_digest"],
        json!(h.held("fleet-all"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merged_tree_is_of_one_tenant() {
    let h = UpatchHarness::start().await;
    h.publish("xfs-fix", "1.0.0", 1).await;
    h.create("fleet-base", &[]).await;
    let globex = |method: &'static str, path: &'static str, body: String| {
        h.as_tenant("globex", method, path, body)
    };
    let missing = (404, json!("not found\n"));
    let all = "/v1/publications/fleet-all";

    // A tree only another tenant has is no tree to merge, and neither
    // is one nobody has: nothing is signed and nothing is written.
    let commands = h.commands().len();
    for sources in [
        &["fleet-base"][..],
        &["fleet-none"],
        &["fleet-base", "fleet-none"],
    ] {
        assert_eq!(globex("PUT", all, merged_body(sources)).await, missing);
    }
    assert_eq!(h.commands().len(), commands);
    assert!(!h.store.log().iter().any(|row| row.0 == "globex"));
    assert!(log_text().contains("refused: the tenant has no such tree to merge"));

    // Each tenant merges its own tree of that name, at its own place
    // and under its own key.
    let (status, _) = globex("PUT", "/v1/publications/fleet-base", publication_body(&[])).await;
    assert_eq!(status, 200);
    let (status, theirs) = globex("PUT", all, merged_body(&["fleet-base"])).await;
    assert_eq!((status, &theirs["head_seq"]), (200, &json!(0)));
    let place = format!("oci://{REGISTRY}/customers/globex/trees");
    let create = h
        .commands()
        .into_iter()
        .rfind(|command| command.starts_with("create "))
        .unwrap();
    assert_eq!(
        create,
        format!(
            "create {place}/fleet-all --tree-id=fleet-all --keys-dir={} \
             --merge-from={place}/fleet-base#fleet-base",
            h.keys_dir("globex").display()
        )
    );
    h.create_merged("fleet-all", &["fleet-base"]).await;

    // A change to acme's tree runs the merge of acme's merged tree and
    // of no other tenant's.
    let commands = h.commands().len();
    assert_eq!(h.add("fleet-base", "xfs-fix").await.0, 200);
    let merges: Vec<String> = h.commands()[commands..]
        .iter()
        .filter(|command| command.starts_with("merge "))
        .cloned()
        .collect();
    assert_eq!(merges.len(), 1, "{merges:?}");
    assert!(merges[0].starts_with(&format!("merge {} ", endpoint("fleet-all"))));
    assert_eq!(merged_at(&h, "fleet-all").await, (2, 1, false));
    assert_eq!(tree_of(&h, "globex", "fleet-all").await["head_seq"], 0);
    let rows = h.store.log();
    let merged = |tenant: &str| {
        rows.iter()
            .filter(|row| row.0 == tenant && row.2 == "tree.merge.done")
            .count()
    };
    // Each tenant's create ran one merge, and the change one more for acme.
    assert_eq!((merged("acme"), merged("globex")), (2, 1));
}

fn certificate_of(tenant: &str) -> Value {
    use base64::Engine;
    use sha2::Digest;

    let der = format!("the certificate of {tenant}\n");
    let digest: String = sha2::Sha256::digest(der.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    json!({"schema": "shirudo.upatch.certificate/1",
           "cert_der": base64::engine::general_purpose::STANDARD.encode(der),
           "cert_sha256": digest})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_reads_the_certificate_its_trees_are_signed_under() {
    let h = UpatchHarness::start().await;
    let certificate = "/v1/certificate";
    assert_eq!(
        h.as_tenant("acme", "GET", certificate, "").await,
        (200, certificate_of("acme"))
    );
    assert_eq!(
        h.as_tenant("globex", "GET", certificate, "").await,
        (200, certificate_of("globex"))
    );
    assert_eq!(
        h.as_tenant("initech", "GET", certificate, "").await,
        (404, json!("not found\n"))
    );
    assert_eq!(h.call(None, "GET", certificate, "").await.status, 401);
    for method in ["PUT", "POST", "DELETE"] {
        assert_eq!(
            h.as_tenant("acme", method, certificate, "").await.0,
            405,
            "{method}"
        );
    }
    assert_eq!(
        h.as_tenant("acme", "GET", "/v1/certificate?x=1", "")
            .await
            .0,
        400
    );
    assert_eq!(
        h.as_tenant("acme", "GET", "/v1/certificate/acme", "")
            .await
            .0,
        404
    );
    // The service made no key and ran nothing.
    assert!(h.commands().is_empty());

    std::fs::remove_file(h.keys_dir("acme").join("cert.der")).unwrap();
    assert_eq!(h.as_tenant("acme", "GET", certificate, "").await.0, 503);
    assert!(log_text().contains("cannot read the certificate"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_the_policy_does_not_name_gets_a_key_and_a_namespace() {
    use std::os::unix::fs::PermissionsExt;

    let h = UpatchHarness::start_with(UpatchOptions {
        provision: true,
        ..UpatchOptions::default()
    })
    .await;
    let tenant = "github-1001";
    let keys = h.dir.path().join("made").join(tenant);
    assert!(!keys.exists());

    // The first call of the tenant makes the key, whatever it asks.
    assert_eq!(h.as_tenant(tenant, "GET", "/v1/upatches", "").await.0, 200);
    let genkey = format!("genkey --keys-dir={}", keys.display());
    assert_eq!(h.commands(), std::slice::from_ref(&genkey));
    let mode = |path: &std::path::Path| path.metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&keys), 0o700);
    assert_eq!(mode(&h.dir.path().join("made")), 0o700);
    assert!(log_text().contains("key.make"));
    assert_eq!(
        h.as_tenant(tenant, "GET", "/v1/certificate", "").await,
        (200, certificate_of(tenant))
    );
    assert_eq!(h.commands(), std::slice::from_ref(&genkey));

    // Its packages are under its own namespace and nowhere else.
    let inside = format!("oci://{REGISTRY}/tenants/{tenant}/xfs-fix:1.0.0");
    for outside in [
        reference("xfs-fix", "1.0.0"),
        format!("oci://{REGISTRY}/tenants/github-1002/xfs-fix:1.0.0"),
        format!("oci://{REGISTRY}/tenants/xfs-fix:1.0.0"),
    ] {
        let body = upatch_body(&outside, 1).to_string();
        assert_eq!(
            h.as_tenant(tenant, "PUT", "/v1/upatches/xfs-fix", body)
                .await
                .0,
            403,
            "{outside}"
        );
    }
    h.push(&inside, 1, &["xfs-fix"]);
    let body = upatch_body(&inside, 1).to_string();
    assert_eq!(
        h.as_tenant(tenant, "PUT", "/v1/upatches/xfs-fix", body)
            .await
            .0,
        200
    );

    // And its trees are signed with its own key.
    let (status, made) = h
        .as_tenant(
            tenant,
            "PUT",
            "/v1/publications/fleet",
            publication_body(&[]),
        )
        .await;
    assert_eq!(status, 200, "{made}");
    let endpoint = format!("oci://{REGISTRY}/tenants/{tenant}/trees/fleet");
    assert_eq!(made["endpoint"], endpoint);
    let create = format!(
        "create {endpoint} --tree-id=fleet --keys-dir={}",
        keys.display()
    );
    assert!(h.publishes().contains(&create), "{:?}", h.publishes());
    let (status, added) = h
        .as_tenant(
            tenant,
            "PUT",
            "/v1/publications/fleet/upatches/xfs-fix",
            append_body(None),
        )
        .await;
    assert_eq!(status, 200, "{added}");

    // A tenant the policy names keeps the key the policy names.
    h.put("xfs-fix", "1.0.0", 2).await;
    assert_eq!(
        h.as_tenant("acme", "GET", "/v1/certificate", "").await,
        (200, certificate_of("acme"))
    );
    assert_eq!(
        h.commands()
            .iter()
            .filter(|c| c.starts_with("genkey"))
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_first_calls_of_a_tenant_make_one_key() {
    let h = UpatchHarness::start_with(UpatchOptions {
        provision: true,
        ..UpatchOptions::default()
    })
    .await;
    let h = &h;
    let call = || async move {
        loop {
            // One command runs at a time: a call that finds it taken
            // is told to come back.
            let (status, _) = h.as_tenant("github-7", "GET", "/v1/certificate", "").await;
            if status != 429 {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let statuses = tokio::join!(call(), call(), call(), call(), call(), call());
    let statuses = <[u16; 6]>::from(statuses);
    assert!(statuses.iter().all(|status| *status == 200), "{statuses:?}");
    assert_eq!(h.commands().len(), 1, "{:?}", h.commands());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_cannot_be_made_serves_nothing() {
    let h = UpatchHarness::start_with(UpatchOptions {
        provision: true,
        ..UpatchOptions::default()
    })
    .await;
    let unavailable = (503, json!("try again later\n"));
    let queries = h.store.queries.lock().unwrap().len();

    h.stub("STUB_TREE_FAIL=genkey");
    for path in ["/v1/upatches", "/v1/certificate", "/v1/publications"] {
        assert_eq!(h.as_tenant("github-1", "GET", path, "").await, unavailable);
    }
    assert_eq!(h.store.queries.lock().unwrap().len(), queries);
    assert!(log_text().contains("cannot make the tenant's key"));
    h.stub("");
    assert_eq!(
        h.as_tenant("github-1", "GET", "/v1/certificate", "").await,
        (200, certificate_of("github-1"))
    );

    // A directory with one of the two files is nobody's to finish.
    let half = h.dir.path().join("made/github-2");
    std::fs::create_dir_all(&half).unwrap();
    std::fs::write(half.join("cert.der"), "a certificate\n").unwrap();
    let ran = h.commands().len();
    assert_eq!(
        h.as_tenant("github-2", "GET", "/v1/certificate", "").await,
        unavailable
    );
    assert_eq!(h.commands().len(), ran);
    assert!(log_text().contains("the keys directory holds one of the two files"));

    // Nor is a directory its group or others can reach.
    let open = h.dir.path().join("made/github-3");
    std::fs::create_dir_all(&open).unwrap();
    let mode = |m| std::fs::Permissions::from_mode(m);
    std::fs::set_permissions(&open, mode(0o750)).unwrap();
    assert_eq!(
        h.as_tenant("github-3", "GET", "/v1/certificate", "").await,
        unavailable
    );
    assert_eq!(h.commands().len(), ran);
    assert!(log_text().contains("the keys directory is open to other users"));
    std::fs::set_permissions(&open, mode(0o700)).unwrap();
    assert_eq!(
        h.as_tenant("github-3", "GET", "/v1/certificate", "").await,
        (200, certificate_of("github-3"))
    );
}

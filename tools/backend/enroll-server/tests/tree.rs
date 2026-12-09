// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The tree service end to end, in-process: both listeners behind the
//! TLS front, the node's query, every operator call, the tokens, and a
//! fake ClickHouse that holds the tables.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::tree::*;
use common::{Replied, log_text, refusal, text};
use enroll_server::operator;
use enroll_server::operator::issuer::SigningKey;
use enroll_server::tenant;
use enroll_server::tree::store;
use serde_json::{Value, json};

const UNASSIGNED: &str = r#"{"schema":"shirudo.tree.assignment/1","status":"unassigned"}"#;

fn tree_of(tenant: &str, tree_id: &str) -> Option<(String, String, String)> {
    Some((
        tree_id.to_string(),
        format!("oci://registry.test/{tenant}/{tree_id}"),
        "stable".to_string(),
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bound_node_is_told_its_tree() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    // The reply byte for byte, its members in the documented order.
    let (status, body) = h.query(&key).await;
    assert_eq!(status, 200);
    assert_eq!(
        text(&body),
        concat!(
            r#"{"schema":"shirudo.tree.assignment/1","status":"assigned","tree_id":"fleet-base","#,
            r#""endpoint":"oci://registry.test/acme/fleet-base","reference":"stable"}"#
        )
    );
    let answer = h
        .nodes
        .request("POST", "/v1/tree", &[], query_body(&key, &h.token_of(&key)))
        .await;
    assert_eq!(answer.headers["content-type"], "application/json");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_and_an_unbound_key_get_one_answer() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    // A key nobody stored.
    let unknown = h.query(&ak(9)).await;
    assert_eq!((unknown.0, text(&unknown.1).as_str()), (200, UNASSIGNED));
    // A key that was bound and is not any more.
    let path = format!("/v1/nodes/{key}");
    assert_eq!(h.as_tenant("acme", "DELETE", &path, "").await.0, 200);
    let unbound = h.query(&key).await;
    assert_eq!(unbound, unknown);
    assert_eq!(h.assigned(&key).await, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_token_of_the_enrolled_tenant_is_answered() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    // Asked first with acme's token, so that its answer is kept.
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    let unassigned = (200, UNASSIGNED.as_bytes().to_vec());
    for token in [
        tenant_token("umbrella"),
        tenant_token("nobody"),
        "s3cret-token-of-nobody-0123456789".into(),
    ] {
        assert_eq!(h.query_with(&key, &token).await, unassigned, "{token}");
    }
    // A token taken out of tenant_tokens no longer names acme.
    let digest = enroll_server::tenant::token::token_sha256(&tenant_token("acme"));
    h.store.tokens.lock().unwrap().remove(&digest);
    let other = h.bind("acme", "fleet-base", "prod", 2).await;
    assert_eq!(h.query(&other).await, unassigned);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_query_is_refused() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    let good = query_body(&key, &h.token_of(&key));
    let before = h.store.lookups();
    for bad in [
        good.replace("query/1", "query/2"),
        good.replace(&key, &key.to_uppercase()),
        good.replace(&key, &key[..66]),
        good.replace(&key, "000b"),
        good.replace(&key, &format!("{key}' OR '1'='1")),
        good.replace(r#"{"ak_name""#, r#"{"tenant":"acme","ak_name""#),
        good.replace(r#"{"ak_name""#, r#"{"ak_name":"000b","ak_name""#),
        good.replace(&format!(r#","tenant_token":"{}""#, h.token_of(&key)), ""),
        good.replace(&h.token_of(&key), "short"),
        format!(r#"["shirudo.tree.query/1","{key}"]"#),
        format!("{good}{good}"),
        "{".into(),
        String::new(),
    ] {
        let (status, body) = h.nodes.send("POST", "/v1/tree", bad.clone()).await;
        assert_eq!(status, 400, "{bad}");
        // Why is for the log, never for the reply.
        assert_eq!(text(&body), "malformed request\n");
    }
    // None of them was looked up.
    assert_eq!(h.store.lookups(), before);
}

fn record(schema: &str, members: Value) -> Value {
    let mut document = json!({ "schema": schema });
    for (name, value) in members.as_object().unwrap() {
        document[name] = value.clone();
    }
    document
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_operator_call_with_a_good_token() {
    let h = TreeHarness::start().await;
    let call = |method: &'static str, path: String, body: String| {
        let h = &h;
        async move { h.as_tenant("acme", method, &path, body).await }
    };
    let none = String::new;
    let endpoint = "oci://registry.test:5000/acme/fleet-base";

    // Trees.
    let tree = record(
        "shirudo.tree.record/1",
        json!({"tree_id": "fleet-base", "endpoint": endpoint, "reference": "stable"}),
    );
    assert_eq!(
        call(
            "PUT",
            "/v1/trees/fleet-base".into(),
            tree_body(endpoint, "stable")
        )
        .await,
        (200, tree.clone())
    );
    assert_eq!(
        call("GET", "/v1/trees/fleet-base".into(), none()).await,
        (200, tree.clone())
    );
    // What a reply gave can be put back.
    assert_eq!(
        call("PUT", "/v1/trees/fleet-base".into(), tree.to_string()).await,
        (200, tree.clone())
    );
    let digest = format!("sha256:{}", "ab".repeat(32));
    assert_eq!(
        call(
            "PUT",
            "/v1/trees/fleet-canary".into(),
            tree_body(endpoint, &digest)
        )
        .await
        .0,
        200
    );
    assert_eq!(
        call("GET", "/v1/trees".into(), none()).await,
        (
            200,
            json!({"schema": "shirudo.tree.records/1", "trees": [
                {"tree_id": "fleet-base", "endpoint": endpoint, "reference": "stable"},
                {"tree_id": "fleet-canary", "endpoint": endpoint, "reference": digest},
            ]})
        )
    );

    // Groups.
    let group = record(
        "shirudo.tree.group/1",
        json!({"group": "prod", "tree_id": "fleet-base"}),
    );
    assert_eq!(
        call("PUT", "/v1/groups/prod".into(), group_body("fleet-base")).await,
        (200, group.clone())
    );
    assert_eq!(
        call("GET", "/v1/groups/prod".into(), none()).await,
        (200, group.clone())
    );
    assert_eq!(
        call("GET", "/v1/groups".into(), none()).await,
        (
            200,
            json!({"schema": "shirudo.tree.groups/1",
                   "groups": [{"group": "prod", "tree_id": "fleet-base"}]})
        )
    );

    // Nodes.
    let key = h.enroll("acme", 1);
    let node = record(
        "shirudo.tree.node/1",
        json!({"ak_name": key, "group": "prod"}),
    );
    // A get says how the key enrolled as well, and answers for a key
    // that enrolled into the tenant before any group has it.
    let enrollment = json!({"node_id": format!("node-{}", &key[64..]), "source": "inventory:test"});
    let state = |group: Value| {
        record(
            "shirudo.tree.node/1",
            json!({"ak_name": key, "group": group, "enrollment": enrollment}),
        )
    };
    assert_eq!(
        call("GET", format!("/v1/nodes/{key}"), none()).await,
        (200, state(Value::Null))
    );
    assert_eq!(
        call("PUT", format!("/v1/nodes/{key}"), node_body("prod")).await,
        (200, node.clone())
    );
    assert_eq!(
        call("GET", format!("/v1/nodes/{key}"), none()).await,
        (200, state(json!("prod")))
    );
    assert_eq!(
        call("GET", "/v1/nodes".into(), none()).await,
        (
            200,
            json!({"schema": "shirudo.tree.nodes/1", "nodes": [{"ak_name": key, "group": "prod"}]})
        )
    );
    assert_eq!(h.assigned(&key).await.unwrap().0, "fleet-base");

    // A delete answers with what it removed.
    assert_eq!(
        call("DELETE", format!("/v1/nodes/{key}"), none()).await,
        (200, node)
    );
    assert_eq!(
        call("DELETE", "/v1/groups/prod".into(), none()).await,
        (200, group)
    );
    assert_eq!(
        call("DELETE", "/v1/trees/fleet-base".into(), none()).await,
        (200, tree)
    );
    let gone = (404, json!("not found\n"));
    for path in ["/v1/groups/prod", "/v1/trees/fleet-base"] {
        assert_eq!(call("GET", path.into(), none()).await, gone, "{path}");
        assert_eq!(call("DELETE", path.into(), none()).await, gone, "{path}");
    }
    // The key is in no group and still enrolled: there is no binding
    // to delete, and a get says so. A key that never enrolled is not
    // the tenant's at all.
    assert_eq!(
        call("DELETE", format!("/v1/nodes/{key}"), none()).await,
        gone
    );
    assert_eq!(
        call("GET", format!("/v1/nodes/{key}"), none()).await,
        (200, state(Value::Null))
    );
    assert_eq!(
        call("GET", format!("/v1/nodes/{}", ak(9)), none()).await,
        gone
    );
    assert_eq!(
        call("GET", "/v1/nodes".into(), none()).await.1["nodes"],
        json!([])
    );

    // Each change is in the log, in order, under the token's names.
    let log = h.store.log();
    let actions: Vec<&str> = log.iter().map(|row| row.2.as_str()).collect();
    assert_eq!(
        actions,
        [
            "tree.put",
            "tree.put",
            "group.put",
            "node.put",
            "node.delete",
            "group.delete",
            "tree.delete"
        ]
    );
    assert!(
        log.iter()
            .all(|row| row.0 == "acme" && row.1 == "acme-operator")
    );
    assert_eq!(log[0].3, "fleet-base");
    assert_eq!(
        serde_json::from_str::<Value>(&log[0].4).unwrap(),
        json!({"endpoint": endpoint, "reference": "stable"})
    );
    assert_eq!(log[3].4, r#"{"group":"prod"}"#);
    assert_eq!(log[4].4, "");
    // The rows name who put them, and a delete keeps what it removed.
    let trees = h.store.trees.lock().unwrap();
    let removed = &trees[&("acme".to_string(), "fleet-base".to_string())];
    assert!(removed.removed);
    assert_eq!(removed.values, [endpoint, "stable"]);
    assert_eq!(removed.by, "acme-operator");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_that_changes_nothing_writes_nothing() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    let (log, lookups) = (h.store.log().len(), h.store.lookups());
    // The same three again.
    h.bind("acme", "fleet-base", "prod", 1).await;
    assert_eq!(h.store.log().len(), log);
    assert_eq!(h.store.count(store::PUT_TREE), 1);
    assert_eq!(h.store.count(store::PUT_GROUP), 1);
    assert_eq!(h.store.count(store::PUT_NODE), 1);
    // And the answers the service remembers stand.
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    assert_eq!(h.store.lookups(), lookups);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_says_who_a_token_speaks_for() {
    let h = TreeHarness::start().await;
    let token = h.token("acme", "alice");
    let (status, session) = h
        .call(Some(&token), "GET", "/v1/session", "")
        .await
        .json_or_text();
    assert_eq!(status, 200);
    assert_eq!(
        session,
        json!({"schema": "shirudo.session/1", "tenant": "acme", "operator": "alice",
               "audience": "shirudo-tree", "expires": START + 600})
    );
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
    let h = TreeHarness::start().await;
    let good = h.claims("acme", "alice");
    let with = |change: fn(&mut Value)| {
        let mut claims = good.clone();
        change(&mut claims);
        claims
    };
    let other = SigningKey::generate_ed25519().unwrap();
    let body = good.to_string();
    let cases: Vec<(&str, String)> = vec![
        ("malformed", "abc".into()),
        ("malformed", "a.b.c".into()),
        ("malformed", format!("{}=", h.ed.token("ed", &good))),
        (
            "too long-lived",
            h.ed.token("ed", &with(|c| c["exp"] = json!(START + 3601))),
        ),
        (
            "issued in the future",
            h.ed.token(
                "ed",
                &with(|c| {
                    c["iat"] = json!(START + 3600);
                    c["exp"] = json!(START + 4200);
                }),
            ),
        ),
        (
            "not yet valid",
            h.ed.token("ed", &with(|c| c["nbf"] = json!(START + 300))),
        ),
        (
            "another issuer",
            h.ed.token("ed", &with(|c| c["iss"] = json!("https://other.test"))),
        ),
        (
            "another audience",
            h.ed.token("ed", &with(|c| c["aud"] = json!("shirudo-enroll"))),
        ),
        ("another key", other.token("ed", &good)),
        ("a key the file lacks", h.ed.token("old", &good)),
        (
            "the other key's algorithm",
            h.ec.sign_as(r#"{"alg":"EdDSA","kid":"ec"}"#, &body),
        ),
        (
            "an algorithm the service lacks",
            h.ed.sign_as(r#"{"alg":"HS256","kid":"ed"}"#, &body),
        ),
        (
            "no algorithm",
            h.ed.sign_as(r#"{"alg":"none","kid":"ed"}"#, &body),
        ),
        (
            "no tenant",
            h.ed.token(
                "ed",
                &with(|c| {
                    c.as_object_mut().unwrap().remove("tenant");
                }),
            ),
        ),
        (
            "a tenant that is no name",
            h.ed.token("ed", &with(|c| c["tenant"] = json!("Acme"))),
        ),
    ];
    let unauthorized = (401, "Bearer".to_string(), "unauthorized\n".to_string());
    for (what, token) in &cases {
        let put = h
            .call(
                Some(token),
                "PUT",
                "/v1/trees/fleet-base",
                tree_body("oci://h/r", "stable"),
            )
            .await;
        assert_eq!(refusal(&put), unauthorized, "{what}");
        let get = h.call(Some(token), "GET", "/v1/trees", "").await;
        assert_eq!(refusal(&get), unauthorized, "{what}");
        let session = h.call(Some(token), "GET", "/v1/session", "").await;
        assert_eq!(refusal(&session), unauthorized, "{what}");
    }
    // No token, and a header that is not a bearer token.
    assert_eq!(
        refusal(&h.call(None, "GET", "/v1/trees", "").await),
        unauthorized
    );
    for header in ["Basic YWxpY2U6c2VjcmV0", "Bearer", "Token abc"] {
        let answer = h
            .operators
            .request("GET", "/v1/nodes", &[("Authorization", header)], "")
            .await;
        assert_eq!(refusal(&answer), unauthorized, "{header}");
    }
    // Nothing was asked of ClickHouse for any of them.
    assert!(h.store.queries.lock().unwrap().is_empty());

    // The token of either key passes, as often as it is shown.
    for token in [h.ed.token("ed", &good), h.ec.token("ec", &good)] {
        for _ in 0..2 {
            assert_eq!(
                h.call(Some(&token), "GET", "/v1/trees", "").await.status,
                200
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_is_good_from_iat_to_exp() {
    let h = TreeHarness::start().await;
    let token = h.token("acme", "alice");
    let status = |token: String| {
        let h = &h;
        async move { h.call(Some(&token), "GET", "/v1/trees", "").await.status }
    };
    assert_eq!(status(token.clone()).await, 200);
    // Ten minutes of life and a minute of leeway.
    h.clock.store(START + 659, Ordering::SeqCst);
    assert_eq!(status(token.clone()).await, 200);
    h.clock.store(START + 660, Ordering::SeqCst);
    assert_eq!(status(token.clone()).await, 401);
    // Before it was issued, by more than the leeway.
    h.clock.store(START - 61, Ordering::SeqCst);
    assert_eq!(status(token.clone()).await, 401);
    h.clock.store(START - 60, Ordering::SeqCst);
    assert_eq!(status(token).await, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_build_is_allowed_to_the_tenant_of_the_token() {
    let h = TreeHarness::start().await;
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    let body = |note: &str| json!({"schema": "shirudo.tree.build/1", "note": note}).to_string();
    let build = |id: &str, note: &str| json!({"schema": "shirudo.tree.build/1", "version_id": id, "note": note});
    let gone = (404, json!("not found\n"));
    let path = format!("/v1/builds/{a}");

    assert_eq!(
        h.as_tenant("acme", "PUT", &path, body("shirudo 2026.11"))
            .await,
        (200, build(&a, "shirudo 2026.11"))
    );
    // The same put again changes nothing, and a body needs no note.
    assert_eq!(
        h.as_tenant("acme", "PUT", &path, body("shirudo 2026.11"))
            .await
            .0,
        200
    );
    assert_eq!(
        h.as_tenant(
            "acme",
            "PUT",
            &format!("/v1/builds/{b}"),
            r#"{"schema":"shirudo.tree.build/1"}"#
        )
        .await,
        (200, build(&b, ""))
    );
    assert_eq!(
        h.as_tenant("acme", "GET", &path, "").await,
        (200, build(&a, "shirudo 2026.11"))
    );
    assert_eq!(
        h.as_tenant("acme", "GET", "/v1/builds", "").await,
        (
            200,
            json!({"schema": "shirudo.tree.builds/1", "builds": [
                {"version_id": a, "note": "shirudo 2026.11"},
                {"version_id": b, "note": ""},
            ]})
        )
    );
    let (status, page) = h.as_tenant("acme", "GET", "/v1/builds?limit=1", "").await;
    assert_eq!((status, &page["next"]), (200, &json!(a)));

    // Another tenant has none of them, and its own put is its own row.
    assert_eq!(h.as_tenant("umbrella", "GET", &path, "").await, gone);
    assert_eq!(h.as_tenant("umbrella", "DELETE", &path, "").await, gone);
    assert_eq!(
        h.as_tenant("umbrella", "GET", "/v1/builds", "").await.1["builds"],
        json!([])
    );
    assert_eq!(
        h.as_tenant("umbrella", "PUT", &path, body("theirs")).await,
        (200, build(&a, "theirs"))
    );

    // A new note replaces the old one, and a delete prints the build.
    assert_eq!(
        h.as_tenant("acme", "PUT", &path, body("pilot")).await,
        (200, build(&a, "pilot"))
    );
    assert_eq!(
        h.as_tenant("acme", "DELETE", &path, "").await,
        (200, build(&a, "pilot"))
    );
    assert_eq!(h.as_tenant("acme", "GET", &path, "").await, gone);
    assert_eq!(h.as_tenant("acme", "DELETE", &path, "").await, gone);
    assert_eq!(
        h.as_tenant("umbrella", "GET", &path, "").await,
        (200, build(&a, "theirs"))
    );

    let malformed = (400, json!("malformed request\n"));
    for (method, path, body) in [
        ("PUT", format!("/v1/builds/{}", "A".repeat(64)), body("x")),
        (
            "GET",
            format!("/v1/builds/{}", "a".repeat(63)),
            String::new(),
        ),
        ("PUT", path.clone(), body(&"n".repeat(257))),
        ("PUT", path.clone(), body("a\tb")),
        (
            "PUT",
            path.clone(),
            json!({"schema": "shirudo.tree.build/1", "version_id": b}).to_string(),
        ),
        (
            "PUT",
            path.clone(),
            json!({"schema": "shirudo.tree.build/1", "tenant": "umbrella"}).to_string(),
        ),
    ] {
        assert_eq!(
            h.as_tenant("acme", method, &path, body).await,
            malformed,
            "{method} {path}"
        );
    }

    let log = h.store.log();
    let changes: Vec<(&str, &str, &str, &str)> = log
        .iter()
        .map(|row| {
            (
                row.0.as_str(),
                row.2.as_str(),
                row.3.as_str(),
                row.4.as_str(),
            )
        })
        .collect();
    assert_eq!(
        changes,
        [
            (
                "acme",
                "build.put",
                a.as_str(),
                r#"{"note":"shirudo 2026.11"}"#
            ),
            ("acme", "build.put", b.as_str(), r#"{"note":""}"#),
            ("umbrella", "build.put", a.as_str(), r#"{"note":"theirs"}"#),
            ("acme", "build.put", a.as_str(), r#"{"note":"pilot"}"#),
            ("acme", "build.delete", a.as_str(), ""),
        ]
    );
    let builds = h.store.builds.lock().unwrap();
    let removed = &builds[&("acme".to_string(), a.clone())];
    assert!(removed.removed && removed.by == "acme-operator");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_sees_and_changes_only_its_own_rows() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    let gone = (404, json!("not found\n"));
    let node = format!("/v1/nodes/{key}");

    // umbrella has none of acme's rows, by name or in a list.
    for path in ["/v1/trees/fleet-base", "/v1/groups/prod", node.as_str()] {
        assert_eq!(
            h.as_tenant("umbrella", "GET", path, "").await,
            gone,
            "{path}"
        );
        assert_eq!(
            h.as_tenant("umbrella", "DELETE", path, "").await,
            gone,
            "{path}"
        );
    }
    for (path, list) in [
        ("/v1/trees", "trees"),
        ("/v1/groups", "groups"),
        ("/v1/nodes", "nodes"),
    ] {
        let (status, reply) = h.as_tenant("umbrella", "GET", path, "").await;
        assert_eq!((status, &reply[list]), (200, &json!([])), "{path}");
    }
    // A group cannot name another tenant's tree, nor a node its group.
    assert_eq!(
        h.as_tenant(
            "umbrella",
            "PUT",
            "/v1/groups/prod",
            group_body("fleet-base")
        )
        .await,
        gone
    );
    assert_eq!(
        h.as_tenant(
            "umbrella",
            "PUT",
            &format!("/v1/nodes/{}", ak(2)),
            node_body("prod")
        )
        .await,
        gone
    );

    // umbrella has a tree and a group of the same names, with its own
    // values, and acme's stay as they were.
    h.bind("umbrella", "fleet-base", "prod", 2).await;
    assert_eq!(h.assigned(&ak(2)).await, tree_of("umbrella", "fleet-base"));
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    let (_, mine) = h.as_tenant("umbrella", "GET", "/v1/nodes", "").await;
    assert_eq!(mine["nodes"], json!([{"ak_name": ak(2), "group": "prod"}]));

    // A key that enrolled into acme is not umbrella's to bind, to read
    // or to unbind, and the refusal is the one an unknown name gets.
    assert_eq!(
        h.as_tenant("umbrella", "PUT", &node, node_body("prod"))
            .await,
        gone
    );
    assert_eq!(h.as_tenant("umbrella", "GET", &node, "").await, gone);
    assert_eq!(h.as_tenant("umbrella", "DELETE", &node, "").await, gone);
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    assert_eq!(h.store.nodes.lock().unwrap()[&key].values, ["acme", "prod"]);

    // Nor once acme lets go of it.
    assert_eq!(h.as_tenant("acme", "DELETE", &node, "").await.0, 200);
    assert_eq!(
        h.as_tenant("umbrella", "PUT", &node, node_body("prod"))
            .await,
        gone
    );
    assert_eq!(h.assigned(&key).await, None);
    // A key that enrolled nowhere is no tenant's.
    let stray = format!("/v1/nodes/{}", ak(5));
    assert_eq!(
        h.as_tenant("acme", "PUT", &stray, node_body("prod")).await,
        gone
    );

    // A binding put past the service in a tenant the key did not
    // enroll into assigns no tree.
    h.store.nodes.lock().unwrap().insert(
        key.clone(),
        Row {
            values: vec!["umbrella".into(), "prod".into()],
            removed: false,
            by: "by hand".into(),
        },
    );
    assert_eq!(h.assigned(&key).await, None);
    assert_eq!(h.assigned(&ak(2)).await, tree_of("umbrella", "fleet-base"));
    let log = log_text();
    assert_eq!(
        log.matches("the key did not enroll into the tenant")
            .count(),
        3
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_in_use_is_not_deleted() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    let in_use = (409, json!("in use\n"));
    let node = format!("/v1/nodes/{key}");
    assert_eq!(
        h.as_tenant("acme", "DELETE", "/v1/trees/fleet-base", "")
            .await,
        in_use
    );
    assert_eq!(
        h.as_tenant("acme", "DELETE", "/v1/groups/prod", "").await,
        in_use
    );
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    // A group of another tenant does not hold a tree of this name.
    h.bind("umbrella", "fleet-base", "prod", 2).await;
    assert_eq!(h.as_tenant("acme", "DELETE", &node, "").await.0, 200);
    assert_eq!(
        h.as_tenant("acme", "DELETE", "/v1/trees/fleet-base", "")
            .await,
        in_use
    );
    assert_eq!(
        h.as_tenant("acme", "DELETE", "/v1/groups/prod", "").await.0,
        200
    );
    assert_eq!(
        h.as_tenant("acme", "DELETE", "/v1/trees/fleet-base", "")
            .await
            .0,
        200
    );
    // umbrella's are untouched.
    assert_eq!(h.assigned(&ak(2)).await, tree_of("umbrella", "fleet-base"));
    // A group moves to another tree, which frees the first.
    h.bind("acme", "fleet-base", "prod", 1).await;
    let put = tree_body("oci://registry.test/acme/fleet-next", "stable");
    assert_eq!(
        h.as_tenant("acme", "PUT", "/v1/trees/fleet-next", put)
            .await
            .0,
        200
    );
    assert_eq!(
        h.as_tenant("acme", "PUT", "/v1/groups/prod", group_body("fleet-next"))
            .await
            .0,
        200
    );
    assert_eq!(
        h.as_tenant("acme", "DELETE", "/v1/trees/fleet-base", "")
            .await
            .0,
        200
    );
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-next"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_is_remembered_until_an_operator_writes() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    assert_eq!(h.store.lookups(), 0);
    for _ in 0..3 {
        assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
        assert_eq!(h.assigned(&ak(9)).await, None);
    }
    // One lookup for each key, the unbound one too.
    assert_eq!(h.store.lookups(), 2);
    // A read forgets nothing.
    assert_eq!(h.as_tenant("acme", "GET", "/v1/trees", "").await.0, 200);
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    assert_eq!(h.store.lookups(), 2);

    // The tree's reference moves: the next query has it.
    let moved = tree_body("oci://registry.test/acme/fleet-base", "v2");
    assert_eq!(
        h.as_tenant("acme", "PUT", "/v1/trees/fleet-base", moved)
            .await
            .0,
        200
    );
    assert_eq!(h.assigned(&key).await.unwrap().2, "v2");
    assert_eq!(h.store.lookups(), 3);
    // So does a change in another tenant, and a key bound since.
    h.bind("umbrella", "fleet-base", "prod", 9).await;
    assert_eq!(h.assigned(&ak(9)).await, tree_of("umbrella", "fleet-base"));
    // A refused change forgets nothing.
    let lookups = h.store.lookups();
    assert_eq!(h.assigned(&key).await.unwrap().2, "v2");
    assert_eq!(
        h.as_tenant("acme", "DELETE", "/v1/trees/fleet-base", "")
            .await
            .0,
        409
    );
    assert_eq!(h.assigned(&key).await.unwrap().2, "v2");
    assert_eq!(h.store.lookups(), lookups + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_is_looked_up_again_after_its_ttl() {
    let h = TreeHarness::start_with(TreeOptions {
        ttl: 1,
        ..TreeOptions::default()
    })
    .await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    assert_eq!(h.store.lookups(), 1);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    assert_eq!(h.store.lookups(), 2);

    // ClickHouse goes away. The answer has outlived its time again and
    // cannot be looked up: what the key was last told still serves.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    h.store.down.store(true, Ordering::SeqCst);
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    // A key that was never asked for has no answer to fall back on.
    let (status, body) = h.query(&ak(9)).await;
    assert_eq!((status, text(&body).as_str()), (503, "try again later\n"));
    h.store.down.store(false, Ordering::SeqCst);
    assert_eq!(h.assigned(&ak(9)).await, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clickhouse_down() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    h.store.down.store(true, Ordering::SeqCst);
    // A remembered answer serves, and nothing else does.
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    assert_eq!(h.query(&ak(9)).await.0, 503);
    let unavailable = (503, json!("try again later\n"));
    for (method, path, body) in [
        ("GET", "/v1/trees", String::new()),
        ("GET", "/v1/trees/fleet-base", String::new()),
        ("PUT", "/v1/trees/fleet-base", tree_body("oci://h/r", "v2")),
        ("DELETE", "/v1/groups/prod", String::new()),
        ("PUT", "/v1/groups/prod", group_body("fleet-base")),
    ] {
        assert_eq!(
            h.as_tenant("acme", method, path, body).await,
            unavailable,
            "{method} {path}"
        );
    }
    // A token is still checked first.
    assert_eq!(h.call(None, "GET", "/v1/trees", "").await.status, 401);
    // The health check does not ask ClickHouse.
    assert_eq!(h.nodes.send("GET", "/healthz", "").await.0, 200);
    h.store.down.store(false, Ordering::SeqCst);
    assert_eq!(h.assigned(&ak(9)).await, None);
    assert_eq!(h.as_tenant("acme", "GET", "/v1/trees", "").await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_that_fails_half_way_is_made_again() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    assert_eq!(h.assigned(&key).await.unwrap().2, "stable");
    let moved = || tree_body("oci://registry.test/acme/fleet-base", "v2");
    let put = || h.as_tenant("acme", "PUT", "/v1/trees/fleet-base", moved());

    // The log cannot be written: nothing changes.
    *h.store.fail.lock().unwrap() = Some(tenant::store::LOG_CHANGE);
    assert_eq!(put().await.0, 503);
    assert_eq!(h.store.count(store::PUT_TREE), 1);
    // The log line went in and the row did not.
    *h.store.fail.lock().unwrap() = Some(store::PUT_TREE);
    let log = h.store.log().len();
    assert_eq!(put().await.0, 503);
    assert_eq!(h.store.log().len(), log + 1);
    assert_eq!(h.assigned(&key).await.unwrap().2, "stable");
    // Made again, it is logged again and takes effect.
    *h.store.fail.lock().unwrap() = None;
    assert_eq!(put().await.0, 200);
    assert_eq!(h.store.log().len(), log + 2);
    assert_eq!(h.assigned(&key).await.unwrap().2, "v2");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_the_service_did_not_write_is_no_answer() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    // Someone inserts a tree a node would refuse, past the service.
    let name = ("acme".to_string(), "fleet-base".to_string());
    h.store.trees.lock().unwrap().get_mut(&name).unwrap().values[0] =
        "https://registry.test/acme/fleet-base".into();
    let (status, body) = h.query(&key).await;
    assert_eq!((status, text(&body).as_str()), (503, "try again later\n"));
    assert_eq!(
        h.as_tenant("acme", "GET", "/v1/trees/fleet-base", "")
            .await
            .0,
        503
    );
    assert!(log_text().contains("holds a row the service did not write"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_operator_call_is_refused() {
    let h = TreeHarness::start().await;
    h.bind("acme", "fleet-base", "prod", 1).await;
    let writes = h.store.log().len();
    let malformed = (400, json!("malformed request\n"));
    let endpoint = "oci://registry.test/acme/fleet-base";
    let long = "t".repeat(128);
    let cases: Vec<(&str, String, String)> = vec![
        // A name that is not one of its kind.
        ("PUT", "/v1/trees/.hidden".into(), tree_body(endpoint, "v1")),
        (
            "PUT",
            format!("/v1/trees/{long}"),
            tree_body(endpoint, "v1"),
        ),
        ("GET", "/v1/trees/a%20b".into(), String::new()),
        ("DELETE", "/v1/trees/a:b".into(), String::new()),
        ("PUT", "/v1/groups/Prod".into(), group_body("fleet-base")),
        ("GET", "/v1/groups/-prod".into(), String::new()),
        ("PUT", "/v1/nodes/000b".into(), node_body("prod")),
        (
            "GET",
            format!("/v1/nodes/{}", ak(1).to_uppercase()),
            String::new(),
        ),
        // A value that is not in its form.
        (
            "PUT",
            "/v1/trees/fleet-base".into(),
            tree_body("https://registry.test/fleet", "v1"),
        ),
        (
            "PUT",
            "/v1/trees/fleet-base".into(),
            tree_body("oci://registry.test/a/../b", "v1"),
        ),
        (
            "PUT",
            "/v1/trees/fleet-base".into(),
            tree_body("oci://user@registry.test/fleet", "v1"),
        ),
        (
            "PUT",
            "/v1/trees/fleet-base".into(),
            tree_body(endpoint, "a/b"),
        ),
        (
            "PUT",
            "/v1/trees/fleet-base".into(),
            tree_body(endpoint, &"r".repeat(128)),
        ),
        (
            "PUT",
            "/v1/trees/fleet-base".into(),
            tree_body(&format!("oci://h/{}", "r".repeat(504)), "v1"),
        ),
        ("PUT", "/v1/groups/prod".into(), group_body(".fleet")),
        ("PUT", format!("/v1/nodes/{}", ak(1)), node_body("Prod")),
        // A body of another schema, with a member too many, without
        // one, with one twice, or naming another record than its path.
        (
            "PUT",
            "/v1/trees/fleet-base".into(),
            group_body("fleet-base"),
        ),
        ("PUT", "/v1/groups/prod".into(), node_body("prod")),
        (
            "PUT",
            "/v1/trees/fleet-base".into(),
            tree_body(endpoint, "v1")
                .replace(r#"{"endpoint""#, r#"{"tenant":"umbrella","endpoint""#),
        ),
        (
            "PUT",
            "/v1/trees/fleet-base".into(),
            r#"{"schema":"shirudo.tree.record/1","endpoint":"oci://h/r"}"#.into(),
        ),
        (
            "PUT",
            "/v1/trees/fleet-base".into(),
            tree_body(endpoint, "v1")
                .replace(r#"{"endpoint""#, r#"{"endpoint":"oci://h/r","endpoint""#),
        ),
        (
            "PUT",
            "/v1/trees/fleet-base".into(),
            tree_body(endpoint, "v1")
                .replace(r#"{"endpoint""#, r#"{"tree_id":"fleet-other","endpoint""#),
        ),
        ("PUT", "/v1/trees/fleet-base".into(), String::new()),
        ("PUT", "/v1/trees/fleet-base".into(), "{".into()),
        // A query string where none belongs, or one that is not after=.
        ("GET", "/v1/trees/fleet-base?after=a".into(), String::new()),
        (
            "DELETE",
            "/v1/trees/fleet-base?force=1".into(),
            String::new(),
        ),
        ("GET", "/v1/trees?limit=0".into(), String::new()),
        ("GET", "/v1/trees?after=".into(), String::new()),
        ("GET", "/v1/groups?after=Prod".into(), String::new()),
        (
            "GET",
            "/v1/nodes?after=000b&after=000c".into(),
            String::new(),
        ),
    ];
    for (method, path, body) in cases {
        assert_eq!(
            h.as_tenant("acme", method, &path, body.clone()).await,
            malformed,
            "{method} {path} {body}"
        );
    }
    assert_eq!(h.store.log().len(), writes);
    // The largest values pass.
    let longest = format!("oci://h/{}", "r".repeat(503));
    assert_eq!(longest.len(), 511);
    let path = format!("/v1/trees/{}", "t".repeat(127));
    let body = tree_body(&longest, &"r".repeat(127));
    assert_eq!(h.as_tenant("acme", "PUT", &path, body).await.0, 200);
    let group = format!("/v1/groups/{}", "g".repeat(63));
    assert_eq!(
        h.as_tenant("acme", "PUT", &group, group_body(&"t".repeat(127)))
            .await
            .0,
        200
    );
    assert_eq!(
        h.as_tenant(
            "acme",
            "PUT",
            &format!("/v1/nodes/{}", h.enroll("acme", 3)),
            node_body(&"g".repeat(63))
        )
        .await
        .0,
        200
    );
    // And a node is still answered within 4 KiB.
    assert_eq!(h.assigned(&ak(3)).await.unwrap().1, longest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_listener_serves_its_own_routes() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    let token = h.token("acme", "alice");
    let bearer = format!("Bearer {token}");
    let auth = [("Authorization", bearer.as_str())];
    let not_found =
        |answer: Replied| (answer.status, text(&answer.body)) == (404, "not found\n".into());

    // No operator route on the nodes' listener, token or not.
    for (method, path) in [
        ("GET", "/v1/trees".to_string()),
        ("GET", "/v1/trees/fleet-base".to_string()),
        ("PUT", "/v1/trees/fleet-base".to_string()),
        ("DELETE", "/v1/groups/prod".to_string()),
        ("GET", format!("/v1/nodes/{key}")),
        ("GET", "/v1/nodes".to_string()),
    ] {
        let body = tree_body("oci://h/r", "v9");
        assert!(
            not_found(h.nodes.request(method, &path, &auth, body).await),
            "{method} {path}"
        );
    }
    // No node route on the operators' listener.
    assert!(not_found(
        h.operators
            .request(
                "POST",
                "/v1/tree",
                &auth,
                query_body(&key, &h.token_of(&key))
            )
            .await
    ));
    assert!(not_found(
        h.operators
            .request("POST", "/v1/tree", &[], query_body(&key, &h.token_of(&key)))
            .await
    ));
    // Nothing changed and nothing was looked up.
    assert_eq!(h.store.lookups(), 0);
    assert_eq!(h.store.count(store::PUT_TREE), 1);

    // Other paths and other methods, on each.
    for (client, method, path, status) in [
        (&h.nodes, "GET", "/v1/tree", 405),
        (&h.nodes, "PUT", "/v1/tree", 405),
        (&h.nodes, "POST", "/v1/tree/", 404),
        (&h.nodes, "POST", "/v1/enroll", 404),
        (&h.nodes, "GET", "/", 404),
        (&h.nodes, "POST", "/healthz", 405),
        (&h.nodes, "GET", "/v1/session", 404),
        (&h.operators, "GET", "/v1/session/", 404),
        (&h.operators, "GET", "/v1/sessions", 404),
        (&h.operators, "POST", "/v1/trees", 405),
        (&h.operators, "POST", "/v1/trees/fleet-base", 405),
        (&h.operators, "PATCH", "/v1/groups/prod", 405),
        (&h.operators, "DELETE", "/v1/nodes", 405),
        (&h.operators, "GET", "/v1/trees/", 404),
        (&h.operators, "GET", "/v1/trees/a/b", 404),
        (&h.operators, "GET", "/v1/tenants", 404),
        (&h.operators, "GET", "/v2/trees", 404),
    ] {
        let answer = client.request(method, path, &auth, "").await;
        assert_eq!(answer.status, status, "{method} {path}");
    }
    // The health check is on both, without a token.
    for client in [&h.nodes, &h.operators] {
        let (status, body) = client.send("GET", "/healthz", "").await;
        assert_eq!((status, text(&body).as_str()), (200, "ok\n"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_over_its_cap_is_refused() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    let token = h.token("acme", "alice");
    // A query of 1 KiB passes and one byte more does not.
    let fits = format!(
        "{}{}",
        query_body(&key, &h.token_of(&key)),
        " ".repeat(1024)
    );
    let (most, over) = (&fits[..1024], &fits[..1025]);
    assert_eq!(h.nodes.send("POST", "/v1/tree", most).await.0, 200);
    assert_eq!(h.nodes.send("POST", "/v1/tree", over).await.0, 413);
    // A declared length over the cap is refused before the body: none
    // is sent here, and the reply comes all the same.
    let head = "POST /v1/tree HTTP/1.1\r\nHost: tree.test\r\nContent-Length: 1025\r\n\r\n";
    assert!(
        h.nodes
            .raw(head.as_bytes())
            .await
            .starts_with("HTTP/1.1 413 ")
    );

    // A record of 4 KiB, and a call that takes no body.
    let record = tree_body("oci://registry.test/acme/fleet-base", "stable");
    let padded = format!("{record}{}", " ".repeat(4096));
    let call = |method: &'static str, body: String| {
        let (h, token) = (&h, &token);
        async move {
            h.call(Some(token), method, "/v1/trees/fleet-base", body)
                .await
                .status
        }
    };
    assert_eq!(call("PUT", padded[..4096].to_string()).await, 200);
    assert_eq!(call("PUT", padded[..4097].to_string()).await, 413);
    assert_eq!(call("GET", "{}".to_string()).await, 413);
    assert_eq!(call("DELETE", record).await, 413);
    assert_eq!(call("GET", String::new()).await, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_is_cut_and_goes_on_after_its_last_name() {
    let h = TreeHarness::start().await;
    h.bind("acme", "fleet-base", "prod", 0).await;
    // 300 nodes of acme and one of umbrella among them, put past the
    // service, which a list of 256 entries has to be cut for.
    let key = |n: u32| format!("000b{n:064x}");
    {
        let mut nodes = h.store.nodes.lock().unwrap();
        nodes.clear();
        for n in 0..300 {
            let tenant = if n == 7 { "umbrella" } else { "acme" };
            nodes.insert(
                key(n),
                Row {
                    values: vec![tenant.into(), "prod".into()],
                    removed: n == 9,
                    by: "test".into(),
                },
            );
        }
    }
    let (status, first) = h.as_tenant("acme", "GET", "/v1/nodes", "").await;
    assert_eq!(status, 200);
    let names = |reply: &Value| -> Vec<String> {
        reply["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|node| node["ak_name"].as_str().unwrap().to_string())
            .collect()
    };
    let head = names(&first);
    assert_eq!(head.len(), 256);
    assert_eq!(first["next"], json!(head[255]));
    // 0 to 257 without the other tenant's 7 and the removed 9.
    assert_eq!(head[255], key(257));
    assert!(!head.contains(&key(7)) && !head.contains(&key(9)));

    let rest_path = format!("/v1/nodes?after={}", head[255]);
    let (status, rest) = h.as_tenant("acme", "GET", &rest_path, "").await;
    assert_eq!(status, 200);
    let tail = names(&rest);
    assert_eq!(tail.len(), 42);
    assert_eq!((tail[0].clone(), tail[41].clone()), (key(258), key(299)));
    // The last page names nothing to go on after.
    assert!(rest.get("next").is_none());
    // After the last name there is nothing.
    let end = format!("/v1/nodes?after={}", key(299));
    let (_, none) = h.as_tenant("acme", "GET", &end, "").await;
    assert_eq!(none, json!({"schema": "shirudo.tree.nodes/1", "nodes": []}));

    // Exactly 256 are one page.
    {
        let mut groups = h.store.groups.lock().unwrap();
        groups.clear();
        for n in 0..256 {
            groups.insert(
                ("acme".into(), format!("g{n:03}")),
                Row {
                    values: vec!["fleet-base".into()],
                    removed: false,
                    by: "test".into(),
                },
            );
        }
    }
    let (_, whole) = h.as_tenant("acme", "GET", "/v1/groups", "").await;
    assert_eq!(whole["groups"].as_array().unwrap().len(), 256);
    assert!(whole.get("next").is_none());
    let (_, after) = h
        .as_tenant("acme", "GET", "/v1/groups?after=g253", "")
        .await;
    assert_eq!(
        after["groups"],
        json!([{"group": "g254", "tree_id": "fleet-base"},
               {"group": "g255", "tree_id": "fleet-base"}])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_policy_sets_where_a_list_is_cut() {
    let h = TreeHarness::start_with(TreeOptions {
        list: 2,
        ..TreeOptions::default()
    })
    .await;
    for (group, seed) in [("ga", 1), ("gb", 2), ("gc", 3)] {
        h.bind("acme", "fleet-base", group, seed).await;
    }
    let (status, head) = h.as_tenant("acme", "GET", "/v1/groups", "").await;
    assert_eq!(status, 200, "{head}");
    assert_eq!(
        head["groups"],
        json!([{"group": "ga", "tree_id": "fleet-base"},
               {"group": "gb", "tree_id": "fleet-base"}])
    );
    assert_eq!(head["next"], "gb");
    let (_, rest) = h.as_tenant("acme", "GET", "/v1/groups?after=gb", "").await;
    assert_eq!(
        rest["groups"],
        json!([{"group": "gc", "tree_id": "fleet-base"}])
    );
    assert!(rest.get("next").is_none());
    let (_, nodes) = h.as_tenant("acme", "GET", "/v1/nodes", "").await;
    assert_eq!(nodes["nodes"].as_array().unwrap().len(), 2);
    assert!(nodes["next"].is_string());
    let (_, trees) = h.as_tenant("acme", "GET", "/v1/trees", "").await;
    assert_eq!(trees["trees"].as_array().unwrap().len(), 1);
    assert!(trees.get("next").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_asks_for_fewer_entries_and_never_gets_more() {
    let h = TreeHarness::start_with(TreeOptions {
        list: 3,
        ..TreeOptions::default()
    })
    .await;
    for (group, seed) in [("ga", 1), ("gb", 2), ("gc", 3), ("gd", 4)] {
        h.bind("acme", "fleet-base", group, seed).await;
    }
    let names = |reply: &serde_json::Value| -> Vec<String> {
        reply["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|group| group["group"].as_str().unwrap().to_string())
            .collect()
    };
    let (status, one) = h.as_tenant("acme", "GET", "/v1/groups?limit=1", "").await;
    assert_eq!(status, 200, "{one}");
    assert_eq!(
        (names(&one), &one["next"]),
        (vec!["ga".into()], &json!("ga"))
    );
    let (_, two) = h
        .as_tenant("acme", "GET", "/v1/groups?after=ga&limit=2", "")
        .await;
    assert_eq!(names(&two), ["gb", "gc"]);
    assert_eq!(two["next"], "gc");
    // The order of the two does not matter, and the last answer has
    // no next.
    let (_, last) = h
        .as_tenant("acme", "GET", "/v1/groups?limit=2&after=gc", "")
        .await;
    assert_eq!(names(&last), ["gd"]);
    assert!(last.get("next").is_none());
    // More than the policy lets an answer hold is what the policy lets.
    let (status, capped) = h
        .as_tenant("acme", "GET", "/v1/groups?limit=9999", "")
        .await;
    assert_eq!(status, 200, "{capped}");
    assert_eq!(names(&capped), ["ga", "gb", "gc"]);
    assert_eq!(capped["next"], "gc");
    for path in ["/v1/nodes?limit=1", "/v1/trees?limit=1"] {
        let (status, reply) = h.as_tenant("acme", "GET", path, "").await;
        assert_eq!(status, 200, "{path}: {reply}");
    }
    for bad in [
        "limit=0",
        "limit=10000",
        "limit=1&limit=1",
        "limit=one",
        "first=1",
    ] {
        let path = format!("/v1/groups?{bad}");
        let (status, _) = h.as_tenant("acme", "GET", &path, "").await;
        assert_eq!(status, 400, "{bad}");
    }
    // Only a list takes a limit.
    let (status, _) = h
        .as_tenant("acme", "GET", "/v1/groups/ga?limit=1", "")
        .await;
    assert_eq!(status, 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_per_address_limit_holds_on_each_listener() {
    let h = TreeHarness::start_with(TreeOptions {
        burst: 3,
        ..TreeOptions::default()
    })
    .await;
    let token = h.token("acme", "alice");
    // A malformed query counts as well.
    assert_eq!(h.query(&ak(1)).await.0, 200);
    assert_eq!(h.nodes.send("POST", "/v1/tree", "{").await.0, 400);
    assert_eq!(h.query(&ak(1)).await.0, 200);
    let lookups = h.store.lookups();
    let (status, body) = h.query(&ak(1)).await;
    assert_eq!((status, text(&body).as_str()), (429, "too many requests\n"));
    assert_eq!(h.query(&ak(2)).await.0, 429);
    assert_eq!(h.store.lookups(), lookups);
    // The health check is not a request a node makes, and a path the
    // listener does not have is turned away before it is counted.
    assert_eq!(h.nodes.send("GET", "/healthz", "").await.0, 200);
    assert_eq!(h.nodes.send("GET", "/v1/trees", "").await.0, 404);

    // The operators' listener counts on its own, a call without a
    // token too.
    assert_eq!(
        h.call(Some(&token), "GET", "/v1/trees", "").await.status,
        200
    );
    assert_eq!(h.call(None, "GET", "/v1/trees", "").await.status, 401);
    assert_eq!(
        h.call(Some(&token), "GET", "/v1/groups", "").await.status,
        200
    );
    let queries = h.store.queries.lock().unwrap().len();
    assert_eq!(
        h.call(Some(&token), "GET", "/v1/trees", "").await.status,
        429
    );
    assert_eq!(h.call(None, "GET", "/v1/trees", "").await.status, 429);
    assert_eq!(h.store.queries.lock().unwrap().len(), queries);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_classical_client_is_refused_on_both_listeners() {
    use rustls::crypto::aws_lc_rs::kx_group::{
        SECP256R1, SECP256R1MLKEM768, SECP384R1, X25519, X25519MLKEM768,
    };
    use rustls::version::{TLS12, TLS13};

    let h = TreeHarness::start().await;
    for client in [&h.nodes, &h.operators] {
        for group in [X25519MLKEM768, SECP256R1MLKEM768] {
            let hybrid = client.with_groups(vec![group], &[&TLS13]);
            assert!(client.connect(hybrid).await.is_ok());
        }
        let classical = vec![X25519, SECP256R1, SECP384R1];
        let refused = client.with_groups(classical.clone(), &[&TLS13]);
        assert!(client.connect(refused).await.is_err());
        let refused = client.with_groups(classical, &[&TLS13, &TLS12]);
        assert!(client.connect(refused).await.is_err());
        let old = client.with_groups(vec![X25519MLKEM768, X25519], &[&TLS12]);
        assert!(client.connect(old).await.is_err());
    }
    assert!(h.store.queries.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokens_stay_out_of_the_log() {
    let h = TreeHarness::start().await;
    let good = h.token("logged-tenant", "logged-operator");
    let expired = h.ed.token(
        "ed",
        &json!({"iss": ISSUER, "aud": AUDIENCE, "iat": START - 7200, "exp": START - 3600,
                "sub": "mallory", "tenant": "logged-tenant"}),
    );
    let put = tree_body("oci://registry.test/logged/fleet", "stable");
    assert_eq!(
        h.call(Some(&good), "PUT", "/v1/trees/logged-tree", put.clone())
            .await
            .status,
        200
    );
    assert_eq!(
        h.call(Some(&expired), "PUT", "/v1/trees/logged-tree", put)
            .await
            .status,
        401
    );
    assert_eq!(h.call(None, "GET", "/v1/trees", "").await.status, 401);
    h.store.down.store(true, Ordering::SeqCst);
    assert_eq!(
        h.call(Some(&good), "GET", "/v1/trees", "").await.status,
        503
    );

    let log = log_text();
    // An accepted write names the tenant, the operator and the change.
    let changed = log
        .lines()
        .find(|line| line.contains("changed") && line.contains("logged-tree"))
        .expect("no line for the write");
    for part in ["logged-tenant", "logged-operator", "tree.put"] {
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
async fn both_listeners_stop_on_request() {
    let mut h = TreeHarness::start().await;
    assert_eq!(h.assigned(&ak(1)).await, None);
    // An idle connection does not hold the service up.
    let idle = h.operators.connect(h.operators.hybrid()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(8), h.stop())
        .await
        .unwrap();
    drop(idle);
    assert!(h.nodes.connect(h.nodes.hybrid()).await.is_err());
    assert!(h.operators.connect(h.operators.hybrid()).await.is_err());
}

/// The digest of a tenant's token of the policy, as the harness loads it.
fn policy_digest(tenant: &str) -> String {
    enroll_server::tenant::token::token_sha256(&tenant_token(tenant))
}

/// Has the service make a token for a tenant. Returns the digest and
/// the token of the reply, which is held to its documented form.
async fn mint(h: &TreeHarness, tenant: &str) -> (String, String) {
    let (status, reply) = h.as_tenant(tenant, "POST", "/v1/tenant-tokens", "").await;
    assert_eq!(status, 201, "{reply}");
    let members = reply.as_object().unwrap();
    assert_eq!(members.len(), 5, "{reply}");
    assert_eq!(reply["schema"], "shirudo.tree.tenant-token/1");
    assert_eq!(reply["source"], "operator");
    assert_eq!(reply["put_by"], format!("{tenant}-operator"));
    let digest = reply["token_sha256"].as_str().unwrap().to_string();
    let token = reply["token"].as_str().unwrap().to_string();
    assert_eq!(token.len(), 43);
    assert!(enroll_server::tenant::token::is_tenant_token(&token));
    assert_eq!(enroll_server::tenant::token::token_sha256(&token), digest);
    (digest, token)
}

fn token_entry(digest: &str, source: &str, put_by: &str) -> Value {
    json!({"token_sha256": digest, "source": source, "put_by": put_by})
}

fn token_doc(digest: &str, source: &str, put_by: &str) -> Value {
    record(
        "shirudo.tree.tenant-token/1",
        token_entry(digest, source, put_by),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operator_has_a_tenant_token_made_and_retires_it() {
    let h = TreeHarness::start().await;
    let policy = policy_digest("acme");
    let (first, first_token) = mint(&h, "acme").await;
    let (second, second_token) = mint(&h, "acme").await;
    assert_ne!(first_token, second_token);

    // One token read: the entry, and never the token.
    let path = format!("/v1/tenant-tokens/{first}");
    let made = token_doc(&first, "operator", "acme-operator");
    assert_eq!(
        h.as_tenant("acme", "GET", &path, "").await,
        (200, made.clone())
    );
    let loaded = token_doc(&policy, "policy", "");
    assert_eq!(
        h.as_tenant("acme", "GET", &format!("/v1/tenant-tokens/{policy}"), "")
            .await,
        (200, loaded)
    );

    // The list has both sources in the order of their digests.
    let mut entries = [
        (first.clone(), "operator", "acme-operator"),
        (second.clone(), "operator", "acme-operator"),
        (policy.clone(), "policy", ""),
    ];
    entries.sort();
    let listed: Vec<Value> = entries
        .iter()
        .map(|(digest, source, by)| token_entry(digest, source, by))
        .collect();
    assert_eq!(
        h.as_tenant("acme", "GET", "/v1/tenant-tokens", "").await,
        (
            200,
            json!({"schema": "shirudo.tree.tenant-tokens/1", "tokens": listed})
        )
    );
    // Cut, it names the digest to go on after.
    let (status, page) = h
        .as_tenant("acme", "GET", "/v1/tenant-tokens?limit=2", "")
        .await;
    assert_eq!(status, 200);
    assert_eq!(page["tokens"], json!(listed[..2]));
    assert_eq!(page["next"], entries[1].0.as_str());
    let rest = format!("/v1/tenant-tokens?after={}&limit=2", entries[1].0);
    assert_eq!(
        h.as_tenant("acme", "GET", &rest, "").await,
        (
            200,
            json!({"schema": "shirudo.tree.tenant-tokens/1", "tokens": listed[2..]})
        )
    );

    // Retiring answers with the entry it retired, once.
    assert_eq!(h.as_tenant("acme", "DELETE", &path, "").await, (200, made));
    let missing = (404, json!("not found\n"));
    assert_eq!(h.as_tenant("acme", "DELETE", &path, "").await, missing);
    assert_eq!(h.as_tenant("acme", "GET", &path, "").await, missing);
    let (_, left) = h.as_tenant("acme", "GET", "/v1/tenant-tokens", "").await;
    assert_eq!(left["tokens"].as_array().unwrap().len(), 2);
    // A digest nobody has.
    let nobody = format!("/v1/tenant-tokens/{}", "0".repeat(64));
    assert_eq!(h.as_tenant("acme", "GET", &nobody, "").await, missing);
    assert_eq!(h.as_tenant("acme", "DELETE", &nobody, "").await, missing);

    // A token of the policy is only the policy's to retire.
    let writes = (h.store.log().len(), h.store.count(tenant::store::PUT_TOKEN));
    assert_eq!(
        h.as_tenant("acme", "DELETE", &format!("/v1/tenant-tokens/{policy}"), "")
            .await,
        (409, json!("in the policy\n"))
    );
    assert_eq!(
        (h.store.log().len(), h.store.count(tenant::store::PUT_TOKEN)),
        writes
    );
    assert!(!h.store.tokens.lock().unwrap()[&policy].removed);

    // Each change is logged by its digest, and the row is the caller's.
    let by = |action: &str, digest: &str, value: &str| {
        (
            "acme".to_string(),
            "acme-operator".to_string(),
            action.to_string(),
            digest.to_string(),
            value.to_string(),
        )
    };
    assert_eq!(
        h.store.log(),
        [
            by("tenant-token.put", &first, r#"{"source":"operator"}"#),
            by("tenant-token.put", &second, r#"{"source":"operator"}"#),
            by("tenant-token.delete", &first, ""),
        ]
    );
    let tokens = h.store.tokens.lock().unwrap();
    assert!(tokens[&first].removed && !tokens[&second].removed);
    assert_eq!(tokens[&first].values, ["acme", "operator"]);
    assert_eq!(tokens[&first].by, "acme-operator");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_token_is_its_tenants_alone() {
    let h = TreeHarness::start().await;
    let (ours, _) = mint(&h, "acme").await;
    let (theirs, _) = mint(&h, "globex").await;
    let missing = (404, json!("not found\n"));
    // acme neither reads nor retires what globex has, made or loaded.
    for digest in [theirs.clone(), policy_digest("umbrella")] {
        let path = format!("/v1/tenant-tokens/{digest}");
        assert_eq!(h.as_tenant("acme", "GET", &path, "").await, missing);
        assert_eq!(h.as_tenant("acme", "DELETE", &path, "").await, missing);
    }
    assert!(!h.store.tokens.lock().unwrap()[&theirs].removed);
    let digests = |reply: Value| -> Vec<String> {
        let tokens = reply["tokens"].as_array().unwrap();
        tokens
            .iter()
            .map(|token| token["token_sha256"].as_str().unwrap().to_string())
            .collect()
    };
    let mut expected = vec![ours.clone(), policy_digest("acme")];
    expected.sort();
    let (_, listed) = h.as_tenant("acme", "GET", "/v1/tenant-tokens", "").await;
    assert_eq!(digests(listed), expected);
    // A list that goes on after another tenant's digest shows none of
    // that tenant's.
    let after = format!("/v1/tenant-tokens?after={}", "0".repeat(64));
    let (_, listed) = h.as_tenant("acme", "GET", &after, "").await;
    assert_eq!(digests(listed), expected);
    let (_, listed) = h.as_tenant("globex", "GET", "/v1/tenant-tokens", "").await;
    assert_eq!(digests(listed), std::slice::from_ref(&theirs));
    // globex still has its token, and retires it.
    let path = format!("/v1/tenant-tokens/{theirs}");
    assert_eq!(h.as_tenant("globex", "DELETE", &path, "").await.0, 200);
    assert_eq!(
        h.as_tenant("acme", "GET", &format!("/v1/tenant-tokens/{ours}"), "")
            .await
            .0,
        200
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_is_answered_for_a_made_token_until_it_is_retired() {
    let h = TreeHarness::start().await;
    let key = h.bind("acme", "fleet-base", "prod", 1).await;
    let assigned = |token: String| {
        let (h, key) = (&h, &key);
        async move {
            let (status, body) = h.query_with(key, &token).await;
            assert_eq!(status, 200);
            let reply: Value = serde_json::from_slice(&body).unwrap();
            reply["status"] == "assigned"
        }
    };
    let (digest, token) = mint(&h, "acme").await;
    let (_, theirs) = mint(&h, "umbrella").await;
    assert!(assigned(token.clone()).await);
    // The token of another tenant gets the node nothing.
    assert!(!assigned(theirs).await);
    // Remembered, the answer is not looked up again.
    let lookups = h.store.lookups();
    assert!(assigned(token.clone()).await);
    assert_eq!(h.store.lookups(), lookups);
    // Retiring forgets it: the next query is looked up and unassigned.
    let path = format!("/v1/tenant-tokens/{digest}");
    assert_eq!(h.as_tenant("acme", "DELETE", &path, "").await.0, 200);
    assert!(!assigned(token.clone()).await);
    assert_eq!(h.store.lookups(), lookups + 1);
    // The policy's token still serves, and a token made since does:
    // making one forgets the answers too.
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    let lookups = h.store.lookups();
    let (_, again) = mint(&h, "acme").await;
    assert_eq!(h.assigned(&key).await, tree_of("acme", "fleet-base"));
    assert_eq!(h.store.lookups(), lookups + 1);
    assert!(assigned(again).await);
    assert!(!assigned(token).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_has_sixteen_made_tokens_at_once() {
    let h = TreeHarness::start().await;
    let mut made = Vec::new();
    for _ in 0..16 {
        made.push(mint(&h, "acme").await.0);
    }
    let writes = (h.store.log().len(), h.store.count(tenant::store::PUT_TOKEN));
    let too_many = (409, json!("too many tokens\n"));
    let post = |tenant: &'static str| h.as_tenant(tenant, "POST", "/v1/tenant-tokens", "");
    assert_eq!(post("acme").await, too_many);
    assert_eq!(
        (h.store.log().len(), h.store.count(tenant::store::PUT_TOKEN)),
        writes
    );
    // The policy's token does not count, nor another tenant's.
    mint(&h, "umbrella").await;
    // One retired makes room for one.
    let path = format!("/v1/tenant-tokens/{}", made[3]);
    assert_eq!(h.as_tenant("acme", "DELETE", &path, "").await.0, 200);
    mint(&h, "acme").await;
    assert_eq!(post("acme").await, too_many);
    let (_, listed) = h.as_tenant("acme", "GET", "/v1/tenant-tokens", "").await;
    assert_eq!(listed["tokens"].as_array().unwrap().len(), 17);
    assert!(listed.get("next").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_made_token_is_in_its_reply_and_nowhere_else() {
    let h = TreeHarness::start().await;
    let key = h.bind("logged-tenant", "fleet-base", "prod", 1).await;
    let (digest, token) = mint(&h, "logged-tenant").await;
    let path = format!("/v1/tenant-tokens/{digest}");
    // Every later reply, a refused retire and a failed call included.
    let mut replies = Vec::new();
    for (method, path) in [
        ("GET", path.as_str()),
        ("GET", "/v1/tenant-tokens"),
        ("DELETE", path.as_str()),
        ("DELETE", path.as_str()),
    ] {
        let answer = h.as_tenant("logged-tenant", method, path, "").await;
        replies.push(answer.1.to_string());
    }
    assert!(replies.iter().all(|reply| !reply.contains(&token)));
    assert!(replies[..3].iter().all(|reply| reply.contains(&digest)));
    // Nothing the service sent ClickHouse held it but a node's query,
    // which sends its digest.
    let _ = h.query_with(&key, &token).await;
    for q in h.store.queries.lock().unwrap().iter() {
        assert!(!q.query.contains(&token) && !q.body.contains(&token));
        assert!(q.params.values().all(|value| !value.contains(&token)));
    }
    let changes = serde_json::to_string(&*h.store.changes.lock().unwrap()).unwrap();
    assert!(changes.contains(&digest) && !changes.contains(&token));

    let log = log_text();
    assert!(!log.contains(&token));
    // The log names who had which token made and retired, by digest.
    for action in ["tenant-token.put", "tenant-token.delete"] {
        let line = log
            .lines()
            .find(|line| {
                line.contains("changed") && line.contains(action) && line.contains(&digest)
            })
            .unwrap_or_else(|| panic!("no line for {action}"));
        assert!(line.contains("logged-tenant-operator"), "{line}");
    }

    // An operator who names a call by the token and not its digest is
    // refused, and the service's line of the refusal names no subject.
    // The front's own line, at the debug level, has the path of any
    // call it did not answer with 200, as the caller sent it.
    let named = format!("/v1/tenant-tokens/{token}");
    assert_eq!(
        h.as_tenant("logged-tenant", "GET", &named, "").await,
        (400, json!("malformed request\n"))
    );
    let log = log_text();
    let refused = log
        .lines()
        .find(|line| line.contains("malformed call") && line.contains("logged-tenant-operator"))
        .expect("no line for the refusal");
    assert!(refused.contains("tenant-token.get") && !refused.contains(&token));
    for line in log.lines().filter(|line| line.contains(&token)) {
        assert!(line.contains("DEBUG") && line.contains("path="), "{line}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_or_unsigned_token_call_is_refused() {
    let h = TreeHarness::start().await;
    let (digest, _) = mint(&h, "acme").await;
    let writes = (h.store.log().len(), h.store.queries.lock().unwrap().len());
    let malformed = (400, json!("malformed request\n"));
    let one = format!("/v1/tenant-tokens/{digest}");
    for (method, path) in [
        // A name that is not a digest.
        ("GET", format!("/v1/tenant-tokens/{}", &digest[..63])),
        ("GET", format!("/v1/tenant-tokens/{digest}0")),
        (
            "DELETE",
            format!("/v1/tenant-tokens/{}", digest.to_uppercase()),
        ),
        ("DELETE", "/v1/tenant-tokens/fleet-base".to_string()),
        // A query string a call does not take, or not in its form.
        ("POST", "/v1/tenant-tokens?limit=1".to_string()),
        ("POST", "/v1/tenant-tokens?".to_string()),
        ("GET", format!("{one}?limit=1")),
        ("DELETE", format!("{one}?after={digest}")),
        ("GET", "/v1/tenant-tokens?after=fleet-base".to_string()),
        ("GET", format!("/v1/tenant-tokens?after={}", &digest[..10])),
        ("GET", "/v1/tenant-tokens?limit=0".to_string()),
        ("GET", "/v1/tenant-tokens?limit=x".to_string()),
        ("GET", "/v1/tenant-tokens?before=1".to_string()),
    ] {
        assert_eq!(
            h.as_tenant("acme", method, &path, "").await,
            malformed,
            "{method} {path}"
        );
    }
    // A call that makes a token takes no body, and no digest is put.
    let token = h.token("acme", "alice");
    let call = |method: &'static str, path: String, body: &'static str| {
        let (h, token) = (&h, &token);
        async move { h.call(Some(token), method, &path, body).await.status }
    };
    assert_eq!(call("POST", "/v1/tenant-tokens".into(), "{}").await, 413);
    assert_eq!(call("PUT", one.clone(), "").await, 405);
    assert_eq!(call("PUT", "/v1/tenant-tokens".into(), "").await, 405);
    assert_eq!(call("POST", one.clone(), "").await, 405);
    assert_eq!(call("POST", "/v1/trees".into(), "").await, 405);
    // No token, no call: the service asks ClickHouse nothing.
    for (method, path) in [
        ("POST", "/v1/tenant-tokens"),
        ("GET", "/v1/tenant-tokens"),
        ("GET", one.as_str()),
        ("DELETE", one.as_str()),
    ] {
        let answer = refusal(&h.call(None, method, path, "").await);
        assert_eq!((answer.0, answer.1.as_str()), (401, "Bearer"), "{method}");
        assert_eq!(
            h.call(Some("not.a.token"), method, path, "").await.status,
            401
        );
    }
    assert_eq!(
        (h.store.log().len(), h.store.queries.lock().unwrap().len()),
        writes
    );
    // The nodes' listener has none of the calls.
    assert_eq!(h.nodes.send("POST", "/v1/tenant-tokens", "").await.0, 404);
    assert!(!h.store.tokens.lock().unwrap()[&digest].removed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_calls_with_clickhouse_down() {
    let h = TreeHarness::start().await;
    let (digest, _) = mint(&h, "acme").await;
    let one = format!("/v1/tenant-tokens/{digest}");
    let unavailable = (503, json!("try again later\n"));
    let calls = [
        ("POST", "/v1/tenant-tokens"),
        ("GET", "/v1/tenant-tokens"),
        ("GET", one.as_str()),
        ("DELETE", one.as_str()),
    ];
    h.store.down.store(true, Ordering::SeqCst);
    for (method, path) in calls {
        let answer = h.as_tenant("acme", method, path, "").await;
        assert_eq!(answer, unavailable, "{method} {path}");
    }
    h.store.down.store(false, Ordering::SeqCst);
    assert_eq!(h.store.tokens.lock().unwrap().len(), 3);

    // The log cannot be written: no row is, and no token is given out.
    let rows = h.store.count(tenant::store::PUT_TOKEN);
    *h.store.fail.lock().unwrap() = Some(tenant::store::LOG_CHANGE);
    assert_eq!(
        h.as_tenant("acme", "POST", "/v1/tenant-tokens", "").await,
        unavailable
    );
    assert_eq!(h.as_tenant("acme", "DELETE", &one, "").await, unavailable);
    assert_eq!(h.store.count(tenant::store::PUT_TOKEN), rows);
    // The log line went in and the row did not: the token made is
    // dropped with the reply, and the one to retire still stands.
    *h.store.fail.lock().unwrap() = Some(tenant::store::PUT_TOKEN);
    let log = h.store.log().len();
    assert_eq!(
        h.as_tenant("acme", "POST", "/v1/tenant-tokens", "").await,
        unavailable
    );
    assert_eq!(h.as_tenant("acme", "DELETE", &one, "").await, unavailable);
    assert_eq!(h.store.log().len(), log + 2);
    *h.store.fail.lock().unwrap() = None;
    assert_eq!(h.as_tenant("acme", "GET", &one, "").await.0, 200);
    let (_, listed) = h.as_tenant("acme", "GET", "/v1/tenant-tokens", "").await;
    assert_eq!(listed["tokens"].as_array().unwrap().len(), 2);
    assert_eq!(h.as_tenant("acme", "DELETE", &one, "").await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_row_the_service_did_not_write_is_no_answer() {
    let h = TreeHarness::start().await;
    // Someone inserts rows past the service: an operator's token that
    // names nobody, and a source the table does not have.
    let unavailable = (503, json!("try again later\n"));
    for (digest, source, by) in [
        ("9".repeat(64), "operator", ""),
        ("8".repeat(64), "imported", "alice"),
        ("7".repeat(64), "policy", "alice"),
    ] {
        h.store.put_token(&digest, "byhand", source, by, false);
        let one = format!("/v1/tenant-tokens/{digest}");
        for (method, path) in [
            ("GET", one.as_str()),
            ("DELETE", one.as_str()),
            ("GET", "/v1/tenant-tokens"),
        ] {
            let answer = h.as_tenant("byhand", method, path, "").await;
            assert_eq!(answer, unavailable, "{method} {source}");
        }
        assert!(!h.store.tokens.lock().unwrap()[&digest].removed);
        h.store.tokens.lock().unwrap().remove(&digest);
    }
    assert!(log_text().contains("holds a row the service did not write"));
    // Another tenant is served all the while.
    assert_eq!(
        h.as_tenant("acme", "GET", "/v1/tenant-tokens", "").await.0,
        200
    );
}

fn provisioning(max_tenants: u32) -> TreeOptions {
    TreeOptions {
        provision: Some(max_tenants),
        ..TreeOptions::default()
    }
}

fn login_doc(operator: &str, tenants: &[&str]) -> Value {
    let tenants: Vec<Value> = tenants
        .iter()
        .map(|tenant| json!({"tenant": tenant, "role": "owner"}))
        .collect();
    json!({"schema": "shirudo.tree.login/1", "operator": operator, "tenants": tenants})
}

#[tokio::test]
async fn the_first_login_of_an_account_makes_its_tenant() {
    let harness = TreeHarness::start_with(provisioning(2)).await;
    let h = &harness;
    let login = |token: String| async move {
        h.call(Some(&token), "POST", "/v1/login", "")
            .await
            .json_or_text()
    };
    let alice = || h.provider_token("1001", "alice@example.com");

    // Made once: the account, its tenant and it as the owner.
    let made = login_doc("sub-of-1001", &["github-1001"]);
    assert_eq!(login(alice()).await, (201, made.clone()));
    assert_eq!(login(alice()).await, (200, made.clone()));
    assert_eq!(
        h.store.log(),
        [(
            "github-1001".to_string(),
            "sub-of-1001".to_string(),
            "tenant.put".to_string(),
            "sub-of-1001".to_string(),
            r#"{"role":"owner"}"#.to_string()
        )]
    );
    assert_eq!(h.store.users.lock().unwrap().len(), 1);
    assert_eq!(
        h.store.users.lock().unwrap()["sub-of-1001"],
        json!({"sub": "sub-of-1001", "connector_id": "github", "user_id": "1001",
               "operator": "sub-of-1001"})
    );
    assert_eq!(
        h.store.tenants.lock().unwrap()["github-1001"],
        "sub-of-1001"
    );

    // Two first logins of one account at once make one tenant.
    let bob = || h.provider_token("1002", "bob@example.com");
    let (first, second) = tokio::join!(login(bob()), login(bob()));
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(statuses, [200, 201]);
    assert_eq!(first.1, second.1);
    assert_eq!(h.store.tenants.lock().unwrap().len(), 2);
    assert_eq!(h.store.count(tenant::store::PUT_TENANT), 2);

    // The service makes two tenants and no third, and an account that
    // has one is not counted again.
    let carol = h.provider_token("1003", "carol@example.com");
    assert_eq!(login(carol).await, (409, json!("too many tenants\n")));
    assert_eq!(h.store.users.lock().unwrap().len(), 2);
    assert_eq!(login(alice()).await, (200, made));

    // A tenant made for another account is nobody else's.
    h.store
        .tenants
        .lock()
        .unwrap()
        .insert("github-1004".into(), "someone-else".into());
    let dave = h.provider_token("1004", "dave@example.com");
    assert_eq!(login(dave).await, (409, json!("in use\n")));
    assert!(!h.store.users.lock().unwrap().contains_key("sub-of-1004"));
}

#[tokio::test]
async fn a_login_makes_a_tenant_only_where_the_policy_and_the_token_allow() {
    // No provision in the policy: the account is told it has no tenant.
    let h = TreeHarness::start().await;
    let alice = h.provider_token("1001", "alice@example.com");
    let none = login_doc("sub-of-1001", &[]);
    assert_eq!(
        h.call(Some(&alice), "POST", "/v1/login", "")
            .await
            .json_or_text(),
        (200, none)
    );
    assert_eq!(h.store.count(tenant::store::PUT_TENANT), 0);
    // A member someone added by hand is found all the same.
    h.store
        .members
        .lock()
        .unwrap()
        .insert(("sub-of-1001".into(), "acme".into()), "owner".into());
    assert_eq!(
        h.call(Some(&alice), "POST", "/v1/login", "")
            .await
            .json_or_text(),
        (200, login_doc("sub-of-1001", &["acme"]))
    );

    let harness = TreeHarness::start_with(provisioning(10)).await;
    let h = &harness;
    let login = |claims: Value| async move {
        let token = h.ed.token("ed", &claims);
        h.call(Some(&token), "POST", "/v1/login", "").await.status
    };
    // A token that names no account at a connector, as one the
    // operator's own issuer signs, makes nothing.
    assert_eq!(login(h.claims("acme", "alice")).await, 200);
    // Nor does an account whose connector and ID make no tenant name.
    for (connector_id, user_id) in [
        ("GitHub", "1"),
        ("github", "a/b"),
        ("", "1"),
        ("github", ""),
    ] {
        let mut claims = h.claims("acme", "alice");
        claims["federated_claims"] = json!({"connector_id": connector_id, "user_id": user_id});
        assert_eq!(login(claims).await, 200, "{connector_id} {user_id}");
    }
    assert_eq!(h.store.count(tenant::store::PUT_TENANT), 0);
    assert!(h.store.users.lock().unwrap().is_empty());

    // The token is checked as for any call, and the call takes POST
    // without a query string.
    let good = h.provider_token("1001", "alice@example.com");
    let call = |token: Option<String>, method: &'static str, path: &'static str| async move {
        h.call(token.as_deref(), method, path, "").await.status
    };
    assert_eq!(call(None, "POST", "/v1/login").await, 401);
    let mut expired = h.claims("acme", "alice");
    expired["exp"] = json!(START - 61);
    expired["iat"] = json!(START - 600);
    assert_eq!(
        call(Some(h.ed.token("ed", &expired)), "POST", "/v1/login").await,
        401
    );
    assert_eq!(call(Some(good.clone()), "GET", "/v1/login").await, 405);
    assert_eq!(
        call(Some(good.clone()), "POST", "/v1/login?tenant=acme").await,
        400
    );
    assert_eq!(h.store.count(tenant::store::PUT_TENANT), 0);

    // ClickHouse down: nothing is made, and the next login makes it.
    h.store.down.store(true, Ordering::SeqCst);
    assert_eq!(call(Some(good.clone()), "POST", "/v1/login").await, 503);
    h.store.down.store(false, Ordering::SeqCst);
    *h.store.fail.lock().unwrap() = Some(tenant::store::PUT_USER);
    assert_eq!(call(Some(good.clone()), "POST", "/v1/login").await, 503);
    *h.store.fail.lock().unwrap() = None;
    assert_eq!(call(Some(good.clone()), "POST", "/v1/login").await, 201);
    assert_eq!(h.store.tenants.lock().unwrap().len(), 1);

    // A token of the provider names no tenant: no other call takes it.
    assert_eq!(call(Some(good), "GET", "/v1/trees").await, 401);
}

#[tokio::test]
async fn a_callers_tenant_is_the_one_its_account_has() {
    let harness = TreeHarness::start_with(TreeOptions {
        provision: Some(10),
        members: true,
        ..TreeOptions::default()
    })
    .await;
    let h = &harness;
    let alice = h.provider_token("1001", "alice@example.com");
    let trees = |token: &str, tenant: Option<&'static str>| {
        let token = token.to_string();
        async move { h.call_in(&token, tenant, "GET", "/v1/trees", "").await }
    };
    let refused = |why: &str| (403, json!(format!("{why}\n")));

    // An account that has not logged in has no tenant to act in.
    assert_eq!(
        trees(&alice, None).await,
        refused("no tenant: log in first")
    );
    assert_eq!(
        trees(&alice, Some("github-1001")).await,
        refused("no tenant: log in first")
    );
    assert_eq!(
        h.call_in(&alice, None, "POST", "/v1/login", "").await.0,
        201
    );

    // With one tenant, a call acts in it, named or not.
    let body = tree_body("oci://registry.example.com/alice/fleet", "stable");
    let put = h
        .call_in(&alice, None, "PUT", "/v1/trees/fleet", body)
        .await;
    assert_eq!(put.0, 200, "{put:?}");
    assert_eq!(trees(&alice, None).await.1["trees"][0]["tree_id"], "fleet");
    assert_eq!(
        trees(&alice, Some("github-1001")).await.1["trees"][0]["tree_id"],
        "fleet"
    );
    assert_eq!(
        h.call_in(&alice, None, "GET", "/v1/session", "").await,
        (
            200,
            json!({"schema": "shirudo.session/1", "tenant": "github-1001",
                   "operator": "sub-of-1001", "audience": "shirudo-tree",
                   "expires": START + 600})
        )
    );
    let logged = h.store.log();
    assert_eq!(logged.last().unwrap().0, "github-1001");
    assert_eq!(logged.last().unwrap().2, "tree.put");

    // A tenant the account is no member of is refused, whoever has it.
    let bob = h.provider_token("1002", "bob@example.com");
    assert_eq!(h.call_in(&bob, None, "POST", "/v1/login", "").await.0, 201);
    assert_eq!(trees(&bob, None).await.1["trees"], json!([]));
    for other in ["github-1001", "acme", "nobody"] {
        assert_eq!(
            trees(&bob, Some(other)).await,
            refused("not a member of the tenant"),
            "{other}"
        );
    }
    assert_eq!(
        h.call_in(&bob, Some("github-1001"), "DELETE", "/v1/trees/fleet", "")
            .await,
        refused("not a member of the tenant")
    );
    // A header that is no tenant's name is no call.
    for bad in ["Acme", "a b", ""] {
        let reply = h.call_in(&bob, Some(bad), "GET", "/v1/trees", "").await;
        assert_eq!(reply, (400, json!("malformed request\n")), "{bad:?}");
    }

    // An account in two tenants names the one it acts in.
    h.store
        .members
        .lock()
        .unwrap()
        .insert(("sub-of-1003".into(), "acme".into()), "owner".into());
    h.store
        .members
        .lock()
        .unwrap()
        .insert(("sub-of-1003".into(), "umbrella".into()), "owner".into());
    let carol = h.provider_token("1003", "carol@example.com");
    assert_eq!(
        trees(&carol, None).await,
        refused("several tenants: name one")
    );
    assert_eq!(trees(&carol, Some("umbrella")).await.0, 200);
    assert_eq!(trees(&carol, Some("github-1001")).await.0, 403);
    assert_eq!(
        h.call_in(&carol, Some("acme"), "GET", "/v1/session", "")
            .await
            .1["tenant"],
        "acme"
    );

    // The service reads an account's tenants once for many calls.
    let asked = h.store.count(operator::LIST_MEMBERSHIPS);
    for _ in 0..5 {
        assert_eq!(trees(&alice, None).await.0, 200);
    }
    assert_eq!(h.store.count(operator::LIST_MEMBERSHIPS), asked);

    // A token that names a tenant is not one of this issuer's, and a
    // token is still checked first.
    let claimed = h.token("acme", "alice");
    assert_eq!(trees(&claimed, None).await.0, 401);
    assert_eq!(trees(&claimed, Some("acme")).await.0, 401);
    assert_eq!(trees("a.b.c", Some("github-1001")).await.0, 401);

    // ClickHouse down: an account whose tenants are not held is told
    // to come back.
    let dave = h.provider_token("1004", "dave@example.com");
    h.store.down.store(true, Ordering::SeqCst);
    assert_eq!(trees(&dave, None).await.0, 503);
}

#[tokio::test]
async fn a_tenant_in_the_token_is_not_changed_by_the_header() {
    let h = TreeHarness::start().await;
    let token = h.token("acme", "alice");
    assert_eq!(h.call_in(&token, None, "GET", "/v1/trees", "").await.0, 200);
    assert_eq!(
        h.call_in(&token, Some("acme"), "GET", "/v1/trees", "")
            .await
            .0,
        200
    );
    assert_eq!(
        h.call_in(&token, Some("umbrella"), "GET", "/v1/trees", "")
            .await,
        (403, json!("not a member of the tenant\n"))
    );
    assert_eq!(
        h.call_in(&token, Some("Acme"), "GET", "/v1/trees", "")
            .await
            .0,
        400
    );
    // A token without a tenant is none here, whatever the header says.
    let bare = h.provider_token("1001", "alice@example.com");
    assert_eq!(
        h.call_in(&bare, Some("acme"), "GET", "/v1/trees", "")
            .await
            .0,
        401
    );
    assert_eq!(h.store.count(operator::LIST_MEMBERSHIPS), 0);
}

/// The name of an endorsement key from a seed.
fn ek_name(seed: char) -> String {
    format!("000b{}", seed.to_string().repeat(64))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_claims_its_machines() {
    let h = TreeHarness::start().await;
    // An RSA endorsement key's name and a P-384 one's.
    let (a, b) = (ek_name('a'), format!("000c{}", "b".repeat(96)));
    let machine = |ek: &str, node: &str| json!({"schema": "shirudo.tree.machine/1", "ek_name": ek, "node_id": node});
    let gone = (404, json!("not found\n"));
    let path = format!("/v1/machines/{a}");

    assert_eq!(
        h.as_tenant("acme", "PUT", &path, machine_body("rack3-node07"))
            .await,
        (200, machine(&a, "rack3-node07"))
    );
    // The same put again changes nothing, and a body may name the key.
    let again = machine(&a, "rack3-node07").to_string();
    assert_eq!(h.as_tenant("acme", "PUT", &path, again).await.0, 200);
    assert_eq!(h.store.log().len(), 1);
    assert_eq!(
        h.as_tenant(
            "acme",
            "PUT",
            &format!("/v1/machines/{b}"),
            machine_body("rack3 node 08")
        )
        .await,
        (200, machine(&b, "rack3 node 08"))
    );
    assert_eq!(
        h.as_tenant("acme", "GET", &path, "").await,
        (200, machine(&a, "rack3-node07"))
    );
    assert_eq!(
        h.as_tenant("acme", "GET", "/v1/machines", "").await,
        (
            200,
            json!({"schema": "shirudo.tree.machines/1", "machines": [
                {"ek_name": a, "node_id": "rack3-node07"},
                {"ek_name": b, "node_id": "rack3 node 08"},
            ]})
        )
    );
    let (status, page) = h.as_tenant("acme", "GET", "/v1/machines?limit=1", "").await;
    assert_eq!((status, &page["next"]), (200, &json!(a)));
    let rest = format!("/v1/machines?after={a}");
    assert_eq!(
        h.as_tenant("acme", "GET", &rest, "").await.1["machines"],
        json!([{"ek_name": b, "node_id": "rack3 node 08"}])
    );

    // A claim is its tenant's own. Another tenant sees none of them,
    // and claims the same key without learning that it is claimed or
    // changing the first claim, and gives its own up the same way.
    assert_eq!(h.as_tenant("umbrella", "GET", &path, "").await, gone);
    assert_eq!(h.as_tenant("umbrella", "DELETE", &path, "").await, gone);
    assert_eq!(
        h.as_tenant("umbrella", "GET", "/v1/machines", "").await.1["machines"],
        json!([])
    );
    assert_eq!(
        h.as_tenant("umbrella", "PUT", &path, machine_body("theirs"))
            .await,
        (200, machine(&a, "theirs"))
    );
    assert_eq!(
        h.as_tenant("acme", "GET", &path, "").await,
        (200, machine(&a, "rack3-node07"))
    );
    assert_eq!(
        h.as_tenant("umbrella", "DELETE", &path, "").await,
        (200, machine(&a, "theirs"))
    );
    assert_eq!(
        h.as_tenant("acme", "GET", &path, "").await,
        (200, machine(&a, "rack3-node07"))
    );

    // A new node ID replaces the old one, and a delete prints the
    // claim.
    assert_eq!(
        h.as_tenant("acme", "PUT", &path, machine_body("rack4-node01"))
            .await,
        (200, machine(&a, "rack4-node01"))
    );
    assert_eq!(
        h.as_tenant("acme", "DELETE", &path, "").await,
        (200, machine(&a, "rack4-node01"))
    );
    assert_eq!(h.as_tenant("acme", "GET", &path, "").await, gone);
    assert_eq!(h.as_tenant("acme", "DELETE", &path, "").await, gone);

    let log = h.store.log();
    let changes: Vec<_> = log
        .iter()
        .map(|(tenant, operator, action, subject, value)| {
            (
                tenant.as_str(),
                operator.as_str(),
                action.as_str(),
                subject == &a,
                value.as_str(),
            )
        })
        .collect();
    assert_eq!(
        changes,
        [
            (
                "acme",
                "acme-operator",
                "machine.put",
                true,
                r#"{"node_id":"rack3-node07"}"#
            ),
            (
                "acme",
                "acme-operator",
                "machine.put",
                false,
                r#"{"node_id":"rack3 node 08"}"#
            ),
            (
                "umbrella",
                "umbrella-operator",
                "machine.put",
                true,
                r#"{"node_id":"theirs"}"#
            ),
            ("umbrella", "umbrella-operator", "machine.delete", true, ""),
            (
                "acme",
                "acme-operator",
                "machine.put",
                true,
                r#"{"node_id":"rack4-node01"}"#
            ),
            ("acme", "acme-operator", "machine.delete", true, ""),
        ]
    );

    let malformed = (400, json!("malformed request\n"));
    for (method, path, body) in [
        (
            "PUT",
            format!("/v1/machines/000b{}", "A".repeat(64)),
            machine_body("x"),
        ),
        (
            "PUT",
            format!("/v1/machines/{}", "a".repeat(68)),
            machine_body("x"),
        ),
        (
            "GET",
            format!("/v1/machines/000b{}", "a".repeat(63)),
            String::new(),
        ),
        (
            "PUT",
            format!("/v1/machines/000c{}", "a".repeat(64)),
            machine_body("x"),
        ),
        (
            "PUT",
            format!("/v1/machines/000b{}", "a".repeat(96)),
            machine_body("x"),
        ),
        (
            "GET",
            format!("/v1/machines/000c{}", "A".repeat(96)),
            String::new(),
        ),
        ("GET", "/v1/machines?after=x".to_string(), String::new()),
        ("PUT", path.clone(), machine_body("")),
        ("PUT", path.clone(), machine_body(&"n".repeat(256))),
        ("PUT", path.clone(), machine_body("a\tb")),
        (
            "PUT",
            path.clone(),
            r#"{"schema":"shirudo.tree.machine/1"}"#.to_string(),
        ),
        ("PUT", path.clone(), machine(&b, "x").to_string()),
        (
            "PUT",
            path.clone(),
            json!({"schema": "shirudo.tree.machine/1", "node_id": "x", "tenant": "umbrella"})
                .to_string(),
        ),
        (
            "PUT",
            path.clone(),
            json!({"schema": "shirudo.tree.build/1", "node_id": "x"}).to_string(),
        ),
    ] {
        assert_eq!(
            h.as_tenant("acme", method, &path, body).await,
            malformed,
            "{method} {path}"
        );
    }
    assert_eq!(h.as_tenant("acme", "POST", "/v1/machines", "").await.0, 405);
    assert_eq!(h.call(None, "GET", "/v1/machines", "").await.status, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_registers_its_aws_accounts() {
    let h = TreeHarness::start_with(TreeOptions {
        aws_principal: Some("arn:aws:iam::999900001111:role/shirudo-backend"),
        ..TreeOptions::default()
    })
    .await;
    let (a, b) = ("111122223333", "444455556666");
    let rules = json!({"regions": ["us-east-1", "eu-west-1"],
                       "image_ids": ["ami-0123456789abcdef0"],
                       "require_tags": {"shirudo": "o'neil \\ é", "env": "prod"}});
    let entry = |account: &str, role: &str, more: &Value| {
        let mut doc = json!({"account": account, "role": role, "regions": ["us-east-1"],
                             "image_ids": [], "require_tags": {}});
        for (key, value) in more.as_object().unwrap() {
            doc[key] = value.clone();
        }
        doc
    };
    // A record a call names says what the role must trust: the
    // backend's principal, under the external ID of the caller's
    // tenant.
    let one = |tenant: &str, account: &str, role: &str, more: &Value| {
        let mut doc = entry(account, role, more);
        doc["schema"] = json!("shirudo.tree.aws-account/1");
        doc["external_id"] = json!(format!("shirudo:{tenant}"));
        doc["principal"] = json!("arn:aws:iam::999900001111:role/shirudo-backend");
        doc
    };
    let none = json!({});
    let gone = (404, json!("not found\n"));
    let path = format!("/v1/aws-accounts/{a}");

    assert_eq!(
        h.as_tenant("acme", "PUT", &path, aws_account_body(none.clone()))
            .await,
        (200, one("acme", a, "shirudo-enroll", &none))
    );
    // What a GET returns is a body a PUT takes, which changes nothing.
    let again = one("acme", a, "shirudo-enroll", &none).to_string();
    let again = again
        .replace(r#","external_id":"shirudo:acme""#, "")
        .replace(
            r#","principal":"arn:aws:iam::999900001111:role/shirudo-backend""#,
            "",
        );
    assert_eq!(h.as_tenant("acme", "PUT", &path, again).await.0, 200);
    assert_eq!(h.store.count(tenant::store::PUT_AWS_ACCOUNT), 1);
    assert_eq!(
        h.as_tenant(
            "acme",
            "PUT",
            &format!("/v1/aws-accounts/{b}"),
            aws_account_body(rules.clone())
        )
        .await,
        (200, one("acme", b, "shirudo-enroll", &rules))
    );
    assert_eq!(
        h.as_tenant("acme", "GET", &path, "").await,
        (200, one("acme", a, "shirudo-enroll", &none))
    );
    assert_eq!(
        h.as_tenant("acme", "GET", "/v1/aws-accounts", "").await,
        (
            200,
            json!({"schema": "shirudo.tree.aws-accounts/1", "accounts": [
                entry(a, "shirudo-enroll", &none),
                entry(b, "shirudo-enroll", &rules),
            ]})
        )
    );
    let (status, page) = h
        .as_tenant("acme", "GET", "/v1/aws-accounts?limit=1", "")
        .await;
    assert_eq!((status, &page["next"]), (200, &json!(a)));
    let rest = format!("/v1/aws-accounts?after={a}");
    assert_eq!(
        h.as_tenant("acme", "GET", &rest, "").await.1["accounts"],
        json!([entry(b, "shirudo-enroll", &rules)])
    );

    // Another tenant sees none of it, registers the same account for
    // itself under its own external ID and takes it away again, all
    // without a change to the first.
    assert_eq!(h.as_tenant("umbrella", "GET", &path, "").await, gone);
    assert_eq!(
        h.as_tenant("umbrella", "GET", "/v1/aws-accounts", "")
            .await
            .1["accounts"],
        json!([])
    );
    let theirs = json!({"role": "theirs"});
    assert_eq!(
        h.as_tenant("umbrella", "PUT", &path, aws_account_body(theirs.clone()))
            .await,
        (200, one("umbrella", a, "theirs", &none))
    );
    assert_eq!(
        h.as_tenant("acme", "GET", &path, "").await,
        (200, one("acme", a, "shirudo-enroll", &none))
    );
    assert_eq!(
        h.as_tenant("umbrella", "DELETE", &path, "").await,
        (200, one("umbrella", a, "theirs", &none))
    );
    assert_eq!(
        h.as_tenant("acme", "GET", &path, "").await,
        (200, one("acme", a, "shirudo-enroll", &none))
    );

    // A put of an account the tenant has replaces what it says.
    let moved = json!({"regions": ["ap-south-1"]});
    assert_eq!(
        h.as_tenant("acme", "PUT", &path, aws_account_body(moved.clone()))
            .await,
        (200, one("acme", a, "shirudo-enroll", &moved))
    );
    assert_eq!(
        h.as_tenant("acme", "DELETE", &path, "").await,
        (200, one("acme", a, "shirudo-enroll", &moved))
    );
    assert_eq!(h.as_tenant("acme", "GET", &path, "").await, gone);
    assert_eq!(h.as_tenant("acme", "DELETE", &path, "").await, gone);

    let log = h.store.log();
    let changes: Vec<_> = log
        .iter()
        .map(|(tenant, _, action, subject, value)| {
            (
                tenant.as_str(),
                action.as_str(),
                subject.as_str(),
                value.as_str(),
            )
        })
        .collect();
    let plain =
        r#"{"role":"shirudo-enroll","regions":["us-east-1"],"image_ids":[],"require_tags":{}}"#;
    assert_eq!(
        changes,
        [
            ("acme", "aws-account.put", a, plain),
            (
                "acme",
                "aws-account.put",
                b,
                r#"{"role":"shirudo-enroll","regions":["us-east-1","eu-west-1"],"image_ids":["ami-0123456789abcdef0"],"require_tags":{"env":"prod","shirudo":"o'neil \\ é"}}"#
            ),
            (
                "umbrella",
                "aws-account.put",
                a,
                r#"{"role":"theirs","regions":["us-east-1"],"image_ids":[],"require_tags":{}}"#
            ),
            ("umbrella", "aws-account.delete", a, ""),
            (
                "acme",
                "aws-account.put",
                a,
                r#"{"role":"shirudo-enroll","regions":["ap-south-1"],"image_ids":[],"require_tags":{}}"#
            ),
            ("acme", "aws-account.delete", a, ""),
        ]
    );

    let malformed = (400, json!("malformed request\n"));
    let body = |more: Value| aws_account_body(more);
    for (method, path, body) in [
        ("PUT", "/v1/aws-accounts/11112222333".to_string(), body(none.clone())),
        ("PUT", "/v1/aws-accounts/1111222233334".to_string(), body(none.clone())),
        ("PUT", "/v1/aws-accounts/11112222333a".to_string(), body(none.clone())),
        ("GET", "/v1/aws-accounts/acme".to_string(), String::new()),
        ("GET", "/v1/aws-accounts?after=x".to_string(), String::new()),
        // A role is named, never given as an ARN or under a path.
        ("PUT", path.clone(), body(json!({"role": ""}))),
        ("PUT", path.clone(), body(json!({"role": "a/b"}))),
        ("PUT", path.clone(), body(json!({"role": "arn:aws:iam::111122223333:role/x"}))),
        ("PUT", path.clone(), body(json!({"role": "r".repeat(65)}))),
        ("PUT", path.clone(), body(json!({"regions": []}))),
        ("PUT", path.clone(), body(json!({"regions": ["us-east-1", "us-east-1"]}))),
        ("PUT", path.clone(), body(json!({"regions": ["US-EAST-1"]}))),
        (
            "PUT",
            path.clone(),
            body(json!({"regions": (0..17).map(|n| format!("r-{n}")).collect::<Vec<_>>()})),
        ),
        ("PUT", path.clone(), body(json!({"image_ids": ["ami-xyz"]}))),
        (
            "PUT",
            path.clone(),
            body(json!({"image_ids": ["ami-00000000", "ami-00000000"]})),
        ),
        (
            "PUT",
            path.clone(),
            body(json!({"image_ids": (0..33).map(|n| format!("ami-{n:08x}")).collect::<Vec<_>>()})),
        ),
        ("PUT", path.clone(), body(json!({"require_tags": {"": "x"}}))),
        ("PUT", path.clone(), body(json!({"require_tags": {"k": "a\tb"}}))),
        ("PUT", path.clone(), body(json!({"require_tags": {"k": "v".repeat(257)}}))),
        (
            "PUT",
            path.clone(),
            body(json!({"require_tags": (0..9).map(|n| (format!("k{n}"), json!("v"))).collect::<serde_json::Map<_, _>>()})),
        ),
        (
            "PUT",
            path.clone(),
            r#"{"schema":"shirudo.tree.aws-account/1","role":"r","regions":["us-east-1"],"require_tags":{"k":"a","k":"b"}}"#.to_string(),
        ),
        ("PUT", path.clone(), body(json!({"account": b}))),
        ("PUT", path.clone(), body(json!({"tenant": "umbrella"}))),
        ("PUT", path.clone(), body(json!({"external_id": "shirudo:umbrella"}))),
        ("PUT", path.clone(), body(json!({"schema": "shirudo.tree.machine/1"}))),
        (
            "PUT",
            path.clone(),
            r#"{"schema":"shirudo.tree.aws-account/1","role":"r"}"#.to_string(),
        ),
    ] {
        assert_eq!(
            h.as_tenant("acme", method, &path, body).await,
            malformed,
            "{method} {path}"
        );
    }
    assert_eq!(
        h.as_tenant("acme", "POST", "/v1/aws-accounts", "").await.0,
        405
    );
    assert_eq!(
        h.call(None, "GET", "/v1/aws-accounts", "").await.status,
        401
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_registers_no_more_aws_accounts_than_it_may() {
    let h = TreeHarness::start_with(TreeOptions {
        aws_accounts: 2,
        ..TreeOptions::default()
    })
    .await;
    let put = |tenant: &'static str, account: &'static str, role: &'static str| {
        let h = &h;
        async move {
            let path = format!("/v1/aws-accounts/{account}");
            h.as_tenant(
                tenant,
                "PUT",
                &path,
                aws_account_body(json!({"role": role})),
            )
            .await
        }
    };
    assert_eq!(put("acme", "111122223333", "one").await.0, 200);
    assert_eq!(put("acme", "444455556666", "two").await.0, 200);
    assert_eq!(
        put("acme", "777788889999", "three").await,
        (409, json!("too many aws accounts\n"))
    );
    assert!(log_text().contains("refused: too many aws accounts"));
    // Without a principal in the policy a record names none.
    let (status, doc) = put("acme", "111122223333", "one-again").await;
    assert_eq!(status, 200, "{doc}");
    assert_eq!(doc["external_id"], json!("shirudo:acme"));
    assert!(doc.get("principal").is_none());
    // Another tenant counts for itself.
    assert_eq!(put("umbrella", "777788889999", "theirs").await.0, 200);
    let gone = "/v1/aws-accounts/444455556666";
    assert_eq!(h.as_tenant("acme", "DELETE", gone, "").await.0, 200);
    assert_eq!(put("acme", "777788889999", "three").await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_claims_no_more_machines_than_it_may() {
    let h = TreeHarness::start_with(TreeOptions {
        machines: 2,
        ..TreeOptions::default()
    })
    .await;
    let put = |tenant: &'static str, seed: char, node: &'static str| {
        let h = &h;
        async move {
            let path = format!("/v1/machines/{}", ek_name(seed));
            h.as_tenant(tenant, "PUT", &path, machine_body(node))
                .await
                .0
        }
    };
    assert_eq!(put("acme", 'a', "one").await, 200);
    assert_eq!(put("acme", 'b', "two").await, 200);
    let path = format!("/v1/machines/{}", ek_name('c'));
    assert_eq!(
        h.as_tenant("acme", "PUT", &path, machine_body("three"))
            .await,
        (409, json!("too many machines\n"))
    );
    assert!(log_text().contains("refused: too many machines"));
    // One it has is still its to change, and another tenant counts
    // for itself.
    assert_eq!(put("acme", 'a', "one again").await, 200);
    assert_eq!(put("umbrella", 'c', "theirs").await, 200);
    let gone = format!("/v1/machines/{}", ek_name('b'));
    assert_eq!(h.as_tenant("acme", "DELETE", &gone, "").await.0, 200);
    assert_eq!(put("acme", 'd', "three").await, 200);
}

// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The SBOM service end to end, in-process: its listener behind the TLS
//! front, every call on the images of a tenant, the tokens and the
//! tenants, a fake ClickHouse that holds the two tables, and the jobs
//! that write the store, a stub of them and the real ones.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use backend_servers::sbom;
use common::sbom::*;
use common::{log_text, refusal, text};
use serde_json::{Value, json};

/// An image as a reply holds one the service stored and no scan read.
fn pending(id: &str, version: &str, root: &str, sbom: &str, built_at: u64) -> Value {
    json!({"schema": "shirudo.sbom.image/1", "image_id": id, "image_version": version,
           "image_root": root, "sbom_format": "cyclonedx-json",
           "sbom_sha256": sha256(sbom.as_bytes()), "built_at": built_at, "state": "pending",
           "scanned_at": 0, "db_version": ""})
}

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

    // A put stores the bytes through the job and answers with a pending
    // image.
    let query = format!("{rooted}&built_at=2026-11-02T08:00:00Z");
    let (status, put) = h.as_tenant("acme", "PUT", &query, sbom(1)).await;
    let image = pending("fleet-os", "2026.11.1", ROOT, &sbom(1), 1_793_606_400);
    assert_eq!((status, &put), (200, &image));
    assert_eq!(
        h.runs(),
        [format!(
            "sbom-put --store file://{}/store --tenant acme --image-id fleet-os \
             --image-version 2026.11.1 --image-root {ROOT} --built-at 2026-11-02T08:00:00Z \
             <file> 600 700",
            h.dir.path().display()
        )]
    );
    let place = format!("acme/fleet-os/2026.11.1/{ROOT}");
    assert_eq!(
        h.stored(&place, "sbom.cdx.json"),
        Some(sbom(1).into_bytes())
    );
    assert_eq!(
        h.as_tenant("acme", "GET", &rooted, "").await,
        (200, image.clone())
    );
    // Without a root, it is another image, which acme does not have.
    let bare = "/v1/sboms/fleet-os/2026.11.1";
    assert_eq!(
        h.as_tenant("acme", "GET", bare, "").await,
        (404, json!("not found\n"))
    );

    // The put again is the image as it is, whatever time it names, and
    // writes no second row.
    let again = format!("{rooted}&built_at=2026-12-01T00:00:00Z");
    assert_eq!(
        h.as_tenant("acme", "PUT", &again, sbom(1)).await,
        (200, image.clone())
    );
    assert_eq!(h.store.count(sbom::PUT_PENDING), 1);
    assert_eq!(h.runs().len(), 2);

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
    assert_eq!(
        h.as_tenant("acme", "PUT", &rooted, sbom(1)).await,
        (200, scanned.clone())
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

    // A delete answers with the image as it was, and the store and the
    // table no longer have it. Its findings stay.
    assert_eq!(
        h.as_tenant("acme", "DELETE", &rooted, "").await,
        (200, scanned)
    );
    assert_eq!(
        h.runs().last().unwrap(),
        &format!(
            "sbom-delete --store file://{}/store --tenant acme --image-id fleet-os \
             --image-version 2026.11.1 --image-root {ROOT}",
            h.dir.path().display()
        )
    );
    assert_eq!(h.stored(&place, "sbom.cdx.json"), None);
    assert_eq!(h.store.row("acme", key), None);
    assert_eq!(h.store.vulns.lock().unwrap().len(), 1);
    let gone = (404, json!("not found\n"));
    assert_eq!(h.as_tenant("acme", "GET", &rooted, "").await, gone);
    assert_eq!(h.as_tenant("acme", "GET", &findings, "").await, gone);
    assert_eq!(h.as_tenant("acme", "DELETE", &rooted, "").await, gone);
    assert_eq!(h.runs().len(), 4);
    // And the image can be stored again, with another SBOM.
    let (status, put) = h.as_tenant("acme", "PUT", &rooted, sbom(2)).await;
    assert_eq!((status, &put["state"]), (200, &json!("pending")));
    assert_eq!(put["sbom_sha256"], sha256(sbom(2).as_bytes()));
    assert_eq!(h.service.job_runs(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_without_a_build_time_takes_the_time_of_the_call() {
    let h = SbomHarness::start().await;
    // START is 2027-01-15T08:00:00Z.
    let put = h.put("fleet-os", "1.0", 1).await;
    assert_eq!(put, pending("fleet-os", "1.0", "", &sbom(1), START));
    let run = &h.runs()[0];
    assert!(
        run.contains(" --built-at 2027-01-15T08:00:00Z <file>"),
        "{run}"
    );
    assert!(!run.contains("--image-root"), "{run}");
    assert_eq!(
        h.stored("acme/fleet-os/1.0/-", "sbom.cdx.json"),
        Some(sbom(1).into_bytes())
    );
    // The job finds PATH in its environment and nothing of the
    // service's own.
    let env = h.job_env();
    assert!(env.iter().any(|line| line.starts_with("PATH=")), "{env:?}");
    for line in &env {
        let name = line.split('=').next().unwrap();
        assert!(
            ["PATH", "PWD", "OLDPWD", "_", "SHLVL"].contains(&name),
            "{line}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_put_is_refused_for() {
    let h = SbomHarness::start().await;
    let path = "/v1/sboms/fleet-os/1.0";
    h.put("fleet-os", "1.0", 1).await;

    // The store is written once.
    assert_eq!(
        h.as_tenant("acme", "PUT", path, sbom(2)).await,
        (409, json!("another sbom\n"))
    );
    assert_eq!(
        h.stored("acme/fleet-os/1.0/-", "sbom.cdx.json"),
        Some(sbom(1).into_bytes())
    );
    // What the job refuses is the caller's mistake.
    let malformed = (400, json!("malformed request\n"));
    assert_eq!(
        h.as_tenant("acme", "PUT", "/v1/sboms/fleet-os/1.1", "<bom/>")
            .await,
        malformed
    );
    // No SBOM at all is refused before a job runs.
    let runs = h.runs().len();
    assert_eq!(
        h.as_tenant("acme", "PUT", "/v1/sboms/fleet-os/1.1", "")
            .await,
        malformed
    );
    assert_eq!(h.runs().len(), runs);
    // A tenant the backend does not know has no image.
    h.stub("STUB_JOB_UNKNOWN=initech");
    assert_eq!(
        h.as_tenant("initech", "PUT", path, sbom(1)).await,
        (404, json!("not found\n"))
    );
    assert_eq!(h.as_tenant("acme", "PUT", path, sbom(1)).await.0, 200);
    // None of them wrote a row.
    assert_eq!(h.store.count(sbom::PUT_PENDING), 1);
    assert_eq!(h.store.images.lock().unwrap().len(), 1);

    let log = log_text();
    for why in [
        "the store holds another sbom for the image",
        "the job refuses the image",
        "the call carries no SBOM",
        "shirudo.tenant_tokens does not name the tenant",
    ] {
        let line = log.lines().find(|line| line.contains(why));
        let line = line.unwrap_or_else(|| panic!("no line for: {why}"));
        assert!(
            line.contains("sbom.put") && line.contains("-operator"),
            "{line}"
        );
    }
    assert!(log.contains("the SBOM is not CycloneDX JSON"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_job_that_fails_is_the_services_failure() {
    let h = SbomHarness::start().await;
    let path = "/v1/sboms/fleet-os/1.0";
    let unavailable = (503, json!("try again later\n"));
    // Every status that names no refusal, and a refusal of the other
    // job.
    for status in [1, 2, 6, 127] {
        h.stub(&format!("STUB_JOB_FAIL=sbom-put\nSTUB_JOB_STATUS={status}"));
        assert_eq!(
            h.as_tenant("acme", "PUT", path, sbom(1)).await,
            unavailable,
            "{status}"
        );
    }
    assert!(h.store.queries.lock().unwrap().is_empty());
    assert_eq!(h.stored("acme/fleet-os/1.0/-", "sbom.cdx.json"), None);
    h.stub("");
    h.put("fleet-os", "1.0", 1).await;

    // A delete whose job fails leaves the row, and the delete made
    // again finishes.
    for status in [1, 3, 4, 5] {
        h.stub(&format!(
            "STUB_JOB_FAIL=sbom-delete\nSTUB_JOB_STATUS={status}"
        ));
        assert_eq!(
            h.as_tenant("acme", "DELETE", path, "").await,
            unavailable,
            "{status}"
        );
    }
    assert!(h.store.row("acme", ("fleet-os", "1.0", "")).is_some());
    assert_eq!(h.store.count(sbom::DELETE_IMAGE), 0);
    h.stub("");
    assert_eq!(h.as_tenant("acme", "DELETE", path, "").await.0, 200);
    assert!(h.store.row("acme", ("fleet-os", "1.0", "")).is_none());

    let log = log_text();
    let failed: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("the job failed"))
        .collect();
    assert!(
        failed
            .iter()
            .any(|l| l.contains("sbom-put") && l.contains("status 6"))
    );
    assert!(
        failed
            .iter()
            .any(|l| l.contains("sbom-delete") && l.contains("status 3"))
    );
    assert!(failed.iter().all(|l| l.contains("acme-operator")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_job_that_takes_too_long_is_ended() {
    let h = SbomHarness::start_with(SbomOptions {
        command_timeout: Duration::from_millis(1500),
        ..SbomOptions::default()
    })
    .await;
    h.stub("STUB_JOB_SLEEP=20");
    let started = std::time::Instant::now();
    assert_eq!(
        h.as_tenant("acme", "PUT", "/v1/sboms/fleet-os/1.0", sbom(1))
            .await,
        (503, json!("try again later\n"))
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(h.store.queries.lock().unwrap().is_empty());
    assert!(log_text().contains("timed out"));
    h.stub("");
    h.put("fleet-os", "1.0", 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_change_to_an_image_at_a_time() {
    let h = SbomHarness::start_with(SbomOptions {
        jobs: 2,
        ..SbomOptions::default()
    })
    .await;
    h.put("fleet-os", "1.0", 1).await;
    h.stub("STUB_JOB_SLEEP=2");
    let busy = (429, json!("a change is running\n"));
    let path = "/v1/sboms/fleet-os/1.0";
    let slow = h.as_tenant("acme", "PUT", path, sbom(1));
    let beside = async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        // The same image, by a put and by a delete.
        assert_eq!(h.as_tenant("acme", "PUT", path, sbom(1)).await, busy);
        assert_eq!(h.as_tenant("acme", "DELETE", path, "").await, busy);
        // Reads go on, and so does a change to the same image of
        // another tenant, which takes the second job.
        assert_eq!(h.as_tenant("acme", "GET", path, "").await.0, 200);
        let other = h.as_tenant("globex", "PUT", path, sbom(1));
        let third = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            // No job is left for a third image.
            h.as_tenant("acme", "PUT", "/v1/sboms/fleet-os/1.1", sbom(1))
                .await
        };
        let (other, third) = tokio::join!(other, third);
        assert_eq!(other.0, 200);
        assert_eq!(third, busy);
    };
    let (slow, ()) = tokio::join!(slow, beside);
    assert_eq!(slow.0, 200);
    // The image is free again.
    h.stub("");
    assert_eq!(h.as_tenant("acme", "DELETE", path, "").await.0, 200);
    assert_eq!(
        h.as_tenant("acme", "PUT", "/v1/sboms/fleet-os/1.1", sbom(1))
            .await
            .0,
        200
    );
    assert!(log_text().contains("a change to the image is running"));
    assert!(log_text().contains("as many jobs as may run are running"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_sees_and_changes_only_its_own_images() {
    let h = SbomHarness::start().await;
    let path = "/v1/sboms/fleet-os/1.0";
    let findings = "/v1/sboms/fleet-os/1.0/findings";
    h.put("fleet-os", "1.0", 1).await;
    let sha = sha256(sbom(1).as_bytes());
    h.store
        .scan("acme", ("fleet-os", "1.0", ""), &sha, "ok", START);
    h.store
        .finding("acme", &sha, START, ("CVE-2026-0001", "openssl", "3.5.1"));

    // Another tenant with a good token has no such image.
    let none = (404, json!("not found\n"));
    assert_eq!(h.as_tenant("globex", "GET", path, "").await, none);
    assert_eq!(h.as_tenant("globex", "GET", findings, "").await, none);
    assert_eq!(h.as_tenant("globex", "DELETE", path, "").await, none);
    assert_eq!(
        h.as_tenant("globex", "GET", "/v1/sboms", "").await,
        (
            200,
            json!({"schema": "shirudo.sbom.images/1", "images": []})
        )
    );
    assert_eq!(h.runs().len(), 1);
    assert!(h.store.row("acme", ("fleet-os", "1.0", "")).is_some());

    // The same image stored by the other tenant is its own: another
    // SBOM is no conflict, and it has its own row and no findings,
    // though the scan of acme found some for an SBOM with the same hash.
    assert_eq!(h.as_tenant("globex", "PUT", path, sbom(2)).await.0, 200);
    assert_eq!(
        h.stored("acme/fleet-os/1.0/-", "sbom.cdx.json"),
        Some(sbom(1).into_bytes())
    );
    assert_eq!(
        h.stored("globex/fleet-os/1.0/-", "sbom.cdx.json"),
        Some(sbom(2).into_bytes())
    );
    h.store
        .scan("globex", ("fleet-os", "1.0", ""), &sha, "ok", START);
    let (status, theirs) = h.as_tenant("globex", "GET", findings, "").await;
    assert_eq!((status, found(&theirs)), (200, (Vec::new(), None)));
    let (_, ours) = h.as_tenant("acme", "GET", findings, "").await;
    assert_eq!(found(&ours).0, strings(&["CVE-2026-0001 openssl 3.5.1"]));
    // A delete by one leaves the other's.
    assert_eq!(h.as_tenant("globex", "DELETE", path, "").await.0, 200);
    assert_eq!(h.as_tenant("acme", "GET", path, "").await.0, 200);
    assert!(h.stored("acme/fleet-os/1.0/-", "sbom.cdx.json").is_some());
    assert_eq!(h.stored("globex/fleet-os/1.0/-", "sbom.cdx.json"), None);
    // Every statement named the tenant of its call's token.
    for query in h.store.queries.lock().unwrap().iter() {
        let tenant = match query.params.get("tenant") {
            Some(tenant) => tenant.clone(),
            None => query.body.clone(),
        };
        assert!(
            tenant.contains("acme") || tenant.contains("globex"),
            "{query:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_findings_are_those_of_the_newest_scan() {
    let h = SbomHarness::start().await;
    let findings = "/v1/sboms/fleet-os/1.0/findings";
    h.put("fleet-os", "1.0", 1).await;
    let sha = sha256(sbom(1).as_bytes());
    let other = sha256(sbom(2).as_bytes());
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
    assert_eq!(h.store.count(sbom::LIST_FINDINGS), 0);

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
    assert_eq!(h.store.count(sbom::LIST_FINDINGS), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_of_findings_is_cut_and_goes_on_after_a_pair() {
    let h = SbomHarness::start_with(SbomOptions {
        lists: (256, 4),
        ..SbomOptions::default()
    })
    .await;
    let findings = "/v1/sboms/fleet-os/1.0/findings";
    h.put("fleet-os", "1.0", 1).await;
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
    for version in ["1.0", "1.1", "1.2"] {
        h.put("fleet-os", version, 1).await;
    }
    h.put("edge-os", "7", 1).await;
    let rooted = format!("/v1/sboms/fleet-os/1.0?root={ROOT}");
    assert_eq!(h.as_tenant("acme", "PUT", &rooted, sbom(1)).await.0, 200);
    assert_eq!(
        h.as_tenant("globex", "PUT", "/v1/sboms/aaa/1", sbom(1))
            .await
            .0,
        200
    );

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
            ("PUT", path, sbom(1)),
            ("GET", path, String::new()),
            ("DELETE", path, String::new()),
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
    assert_eq!(
        refusal(&h.call(None, "PUT", path, sbom(1)).await),
        unauthorized
    );
    // No job ran and nothing was asked of ClickHouse for any of them.
    assert!(h.runs().is_empty());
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
    h.put("fleet-os", "1.0", 1).await;
    let (runs, queries) = (h.runs().len(), h.store.queries.lock().unwrap().len());
    let long = "a".repeat(256);
    let upper = ROOT.to_uppercase();
    let cases: Vec<(&str, String)> = vec![
        // Names out of their form.
        ("GET", "/v1/sboms/.fleet/1.0".into()),
        ("GET", "/v1/sboms/fleet-os/.1".into()),
        ("PUT", "/v1/sboms/fleet%20os/1.0".into()),
        ("PUT", "/v1/sboms/fleet:os/1.0".into()),
        ("DELETE", "/v1/sboms/fleet-os/1,0".into()),
        ("GET", format!("/v1/sboms/{long}/1.0")),
        ("GET", format!("/v1/sboms/fleet-os/{long}/findings")),
        ("PUT", "/v1/sboms/..%2F..%2Fetc/1.0".into()),
        // A root that is none.
        ("GET", "/v1/sboms/fleet-os/1.0?root=".into()),
        ("GET", "/v1/sboms/fleet-os/1.0?root=-".into()),
        ("PUT", "/v1/sboms/fleet-os/1.0?root=abc".into()),
        ("DELETE", format!("/v1/sboms/fleet-os/1.0?root={upper}")),
        (
            "GET",
            format!("/v1/sboms/fleet-os/1.0?root={ROOT}&root={ROOT}"),
        ),
        // A build time that is none, and one where no call takes it.
        ("PUT", "/v1/sboms/fleet-os/1.0?built_at=2026-11-02".into()),
        (
            "PUT",
            "/v1/sboms/fleet-os/1.0?built_at=2026-13-02T08:00:00Z".into(),
        ),
        ("PUT", "/v1/sboms/fleet-os/1.0?built_at=1793606400".into()),
        (
            "GET",
            "/v1/sboms/fleet-os/1.0?built_at=2026-11-02T08:00:00Z".into(),
        ),
        (
            "DELETE",
            "/v1/sboms/fleet-os/1.0?built_at=2026-11-02T08:00:00Z".into(),
        ),
        // Keys no call takes, or not this one.
        ("PUT", "/v1/sboms/fleet-os/1.0?scan=1".into()),
        ("PUT", "/v1/sboms/fleet-os/1.0?tenant=globex".into()),
        ("GET", "/v1/sboms/fleet-os/1.0?".into()),
        ("GET", "/v1/sboms/fleet-os/1.0?limit=5".into()),
        ("PUT", "/v1/sboms/fleet-os/1.0?after=a/b".into()),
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
        let body = if *method == "PUT" {
            sbom(1)
        } else {
            String::new()
        };
        assert_eq!(
            h.as_tenant("acme", method, path, body).await,
            (400, json!("malformed request\n")),
            "{method} {path}"
        );
    }
    // None of them ran a job or asked ClickHouse.
    assert_eq!(h.runs().len(), runs);
    assert_eq!(h.store.queries.lock().unwrap().len(), queries);
    assert!(h.store.row("acme", ("fleet-os", "1.0", "")).is_some());
    let log = log_text();
    let line = log
        .lines()
        .find(|line| line.contains("malformed call") && line.contains("fleet:os"))
        .expect("no line for a malformed call");
    assert!(
        line.contains("acme-operator") && line.contains("sbom.put"),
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
    assert!(h.runs().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_over_its_cap_is_refused() {
    // A cap above what the listener reads at once, so the SBOM takes
    // the path of a large body.
    let cap = 200 * 1024;
    let h = SbomHarness::start_with(SbomOptions {
        sbom_bytes: cap,
        ..SbomOptions::default()
    })
    .await;
    let token = h.token("acme", "alice");
    let padded = format!("{}{}", sbom(1), " ".repeat(cap));
    let call = |method: &'static str, path: &'static str, body: String| {
        let (h, token) = (&h, &token);
        async move { h.call(Some(token), method, path, body).await }
    };
    let path = "/v1/sboms/fleet-os/1.0";
    let largest = padded[..cap].to_string();
    assert_eq!(call("PUT", path, largest.clone()).await.status, 200);
    assert_eq!(
        h.stored("acme/fleet-os/1.0/-", "sbom.cdx.json"),
        Some(largest.into_bytes())
    );
    let over = |method: &'static str, path: &'static str, length: usize| {
        let (h, token) = (&h, &token);
        async move { h.operators.declared(token, method, path, length).await }
    };
    let refused = over("PUT", "/v1/sboms/fleet-os/1.1", cap + 1).await;
    assert!(refused.starts_with("HTTP/1.1 413 "), "{refused}");
    assert!(refused.ends_with("\r\n\r\nbody too large\n"), "{refused}");
    assert_eq!(h.runs().len(), 1);
    // No other call takes a body.
    for (method, path) in [
        ("GET", path),
        ("DELETE", path),
        ("GET", "/v1/sboms"),
        ("GET", "/v1/sboms/fleet-os/1.0/findings"),
    ] {
        assert!(over(method, path, 1).await.starts_with("HTTP/1.1 413 "));
    }
    assert_eq!(call("GET", path, String::new()).await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clickhouse_down() {
    let h = SbomHarness::start().await;
    let path = "/v1/sboms/fleet-os/1.0";
    h.put("fleet-os", "1.0", 1).await;
    h.store.down.store(true, Ordering::SeqCst);
    let unavailable = (503, json!("try again later\n"));
    for (method, path, body) in [
        ("GET", "/v1/sboms", String::new()),
        ("GET", path, String::new()),
        ("GET", "/v1/sboms/fleet-os/1.0/findings", String::new()),
        ("DELETE", path, String::new()),
        // The job stores the image, and the put made again finishes.
        ("PUT", "/v1/sboms/fleet-os/1.1", sbom(2)),
    ] {
        assert_eq!(
            h.as_tenant("acme", method, path, body).await,
            unavailable,
            "{method} {path}"
        );
    }
    // A delete asks ClickHouse first: its job did not run.
    assert_eq!(h.runs().len(), 2);
    assert!(h.stored("acme/fleet-os/1.0/-", "sbom.cdx.json").is_some());
    assert_eq!(h.call(None, "GET", "/v1/sboms", "").await.status, 401);
    assert_eq!(h.operators.send("GET", "/healthz", "").await.0, 200);
    h.store.down.store(false, Ordering::SeqCst);
    assert_eq!(
        h.as_tenant("acme", "GET", "/v1/sboms/fleet-os/1.1", "")
            .await
            .0,
        404
    );
    let (status, put) = h
        .as_tenant("acme", "PUT", "/v1/sboms/fleet-os/1.1", sbom(2))
        .await;
    assert_eq!((status, &put["state"]), (200, &json!("pending")));

    // One statement that fails: the insert of the pending row, and the
    // delete of a row whose image has left the store.
    *h.store.fail.lock().unwrap() = Some(sbom::PUT_PENDING);
    assert_eq!(
        h.as_tenant("acme", "PUT", "/v1/sboms/fleet-os/1.2", sbom(3))
            .await,
        unavailable
    );
    *h.store.fail.lock().unwrap() = Some(sbom::DELETE_IMAGE);
    assert_eq!(h.as_tenant("acme", "DELETE", path, "").await, unavailable);
    assert_eq!(h.stored("acme/fleet-os/1.0/-", "sbom.cdx.json"), None);
    assert!(h.store.row("acme", ("fleet-os", "1.0", "")).is_some());
    *h.store.fail.lock().unwrap() = None;
    assert_eq!(
        h.as_tenant("acme", "PUT", "/v1/sboms/fleet-os/1.2", sbom(3))
            .await
            .0,
        200
    );
    assert_eq!(h.as_tenant("acme", "DELETE", path, "").await.0, 200);
    assert!(h.store.row("acme", ("fleet-os", "1.0", "")).is_none());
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
        assert_eq!(
            h.as_tenant("acme", "DELETE", &path, "").await,
            unavailable,
            "{version}"
        );
    }
    assert!(h.runs().is_empty());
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
        .call(Some(&token), "PUT", "/v1/sboms/fleet-os/1.0", sbom(1))
        .await;
    assert_eq!(
        (over.status, text(&over.body).as_str()),
        (429, "too many requests\n")
    );
    assert_eq!(h.call(None, "GET", "/v1/sboms", "").await.status, 429);
    assert_eq!(h.store.queries.lock().unwrap().len(), queries);
    assert!(h.runs().is_empty());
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
    assert_eq!(h.call(Some(&good), "PUT", path, sbom(1)).await.status, 200);
    assert_eq!(h.call(Some(&good), "PUT", path, sbom(2)).await.status, 409);
    assert_eq!(
        h.call(Some(&expired), "PUT", path, sbom(1)).await.status,
        401
    );
    assert_eq!(h.call(None, "GET", "/v1/sboms", "").await.status, 401);
    assert_eq!(h.call(Some(&good), "DELETE", path, "").await.status, 200);
    h.store.down.store(true, Ordering::SeqCst);
    assert_eq!(
        h.call(Some(&good), "GET", "/v1/sboms", "").await.status,
        503
    );

    let log = log_text();
    // A change names the tenant, the operator, the action and the
    // image.
    for action in ["sbom.put", "sbom.delete"] {
        let changed = log
            .lines()
            .find(|line| {
                line.contains("changed") && line.contains("logged-image") && line.contains(action)
            })
            .unwrap_or_else(|| panic!("no line for {action}"));
        for part in ["acme", "logged-operator", "logged-image/3.2.1/-"] {
            assert!(changed.contains(part), "{changed}");
        }
    }
    // So does a refusal, with its reason.
    let refused = log
        .lines()
        .find(|line| line.contains("refused: ") && line.contains("logged-image"))
        .expect("no line for the refusal");
    for part in ["acme", "logged-operator", "sbom.put", "another sbom"] {
        assert!(refused.contains(part), "{refused}");
    }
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

/// The service with jobs/sbom-put and jobs/sbom-delete of tools/backend
/// themselves, which need python3: the arguments the service passes are
/// those the jobs take, and their statuses are those the service reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_jobs_of_the_backend_take_what_the_service_passes() {
    let python = std::process::Command::new("python3")
        .arg("--version")
        .output();
    if !python.is_ok_and(|output| output.status.success()) {
        eprintln!("skipped: no python3 for the jobs");
        return;
    }
    let h = SbomHarness::start_with(SbomOptions {
        real_jobs: true,
        ..SbomOptions::default()
    })
    .await;
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../test/sbom-store/-");
    let first = fixtures.join(format!("fleet-os/2026.11.1/{ROOT}/sbom.cdx.json"));
    let first = std::fs::read(first).unwrap();
    let other = std::fs::read(fixtures.join("fleet-os/2026.11.6/-/sbom.cdx.json")).unwrap();
    let rooted = format!("/v1/sboms/fleet-os/2026.11.1?root={ROOT}");
    let timed = format!("{rooted}&built_at=2026-11-02T08:00:00Z");

    let (status, put) = h.as_tenant("acme", "PUT", &timed, first.clone()).await;
    assert_eq!(status, 200, "{put}");
    assert_eq!(put["state"], "pending");
    // The store holds the bytes sent, under the tenant, and an
    // image.json that names the hash the service answered with.
    let place = format!("acme/fleet-os/2026.11.1/{ROOT}");
    assert_eq!(h.stored(&place, "sbom.cdx.json"), Some(first.clone()));
    let image: Value = serde_json::from_slice(&h.stored(&place, "image.json").unwrap()).unwrap();
    assert_eq!(image["sbom_sha256"], put["sbom_sha256"]);
    assert_eq!(image["sbom_sha256"], sha256(&first));
    assert_eq!(image["sbom_format"], put["sbom_format"]);
    assert_eq!(image["built_at"], "2026-11-02T08:00:00Z");
    assert_eq!(put["built_at"], 1_793_606_400u64);
    assert_eq!(image["image_root"], ROOT);

    // The same again, another SBOM, one that is not CycloneDX, and a
    // tenant shirudo.tenant_tokens does not name.
    assert_eq!(
        h.as_tenant("acme", "PUT", &rooted, first.clone()).await,
        (200, put.clone())
    );
    assert_eq!(
        h.as_tenant("acme", "PUT", &rooted, other.clone()).await,
        (409, json!("another sbom\n"))
    );
    assert_eq!(
        h.as_tenant(
            "acme",
            "PUT",
            "/v1/sboms/fleet-os/9",
            "{\"bomFormat\": \"SPDX\"}"
        )
        .await,
        (400, json!("malformed request\n"))
    );
    assert_eq!(
        h.as_tenant("stranger", "PUT", &rooted, first.clone()).await,
        (404, json!("not found\n"))
    );
    assert_eq!(
        h.stored(&format!("stranger/fleet-os/2026.11.1/{ROOT}"), "image.json"),
        None
    );
    // An image without a root, at the time of the call.
    let (status, bare) = h
        .as_tenant("acme", "PUT", "/v1/sboms/fleet-os/2026.11.6", other)
        .await;
    assert_eq!((status, &bare["built_at"]), (200, &json!(START)));
    let image = h.stored("acme/fleet-os/2026.11.6/-", "image.json").unwrap();
    let image: Value = serde_json::from_slice(&image).unwrap();
    assert_eq!(image["built_at"], "2027-01-15T08:00:00Z");

    // A delete removes that image from the store and no other.
    assert_eq!(h.as_tenant("acme", "DELETE", &rooted, "").await, (200, put));
    assert_eq!(h.stored(&place, "image.json"), None);
    assert_eq!(h.stored(&place, "sbom.cdx.json"), None);
    assert!(
        h.stored("acme/fleet-os/2026.11.6/-", "image.json")
            .is_some()
    );
    assert_eq!(h.as_tenant("acme", "GET", &rooted, "").await.0, 404);
    // And the image can be stored again, now with the other SBOM.
    let other = std::fs::read(fixtures.join("fleet-os/2026.11.6/-/sbom.cdx.json")).unwrap();
    assert_eq!(h.as_tenant("acme", "PUT", &rooted, other).await.0, 200);
}

// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The SBOM service in-process behind its listener, a fake of
//! ClickHouse that keeps shirudo.sbom_images and shirudo.sbom_vulns in
//! memory, a stand-in for the token issuer, and the two jobs: a stub of
//! them with a directory for a store, or the jobs of tools/backend
//! themselves.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use enroll_server::clickhouse::ClickHouse;
use enroll_server::operator::issuer::{self, SigningKey};
use enroll_server::operator::jwt::Keys;
use enroll_server::sbom::jobs::Jobs;
use enroll_server::sbom::policy::Policy;
use enroll_server::sbom::service::{OperatorApi, Service};
use enroll_server::sbom::store;
use enroll_server::server;
use enroll_server::shirudo::{Setup, Shirudo};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;

use super::upatch::unescaped;
use super::{Answers, Client, Query, Replied, capture_log, manifest_dir, serve_clickhouse};

pub use super::ISSUER;
pub const AUDIENCE: &str = "shirudo-sbom";
pub use super::START;
pub const ROOT: &str = "a3c3f1b0e4c2d7f09e3b6b2a8b1d5e7c4f6a9d0b2c8e1f3a5b7d9c0e2f4a6b8c";

/// A tenant, an image id, a version and a root.
type ImageKey = (String, String, String, String);

/// ClickHouse's HTTP interface from memory: the row of every image with
/// the newest scanned_at, as FINAL reads the table, and the findings.
/// It takes the statements of the service's store and no other text.
#[derive(Default)]
pub struct FakeSboms {
    /// The rows of shirudo.sbom_images, without their tenant.
    pub images: Mutex<BTreeMap<ImageKey, Value>>,
    /// The rows of shirudo.sbom_vulns.
    pub vulns: Mutex<Vec<Value>>,
    pub queries: Mutex<Vec<Query>>,
    /// Answer every query with an error.
    pub down: AtomicBool,
    /// Answer this statement with an error.
    pub fail: Mutex<Option<&'static str>>,
}

fn lines(rows: impl Iterator<Item = Value>) -> String {
    rows.map(|row| format!("{row}\n")).collect()
}

impl FakeSboms {
    /// How many statements of this text arrived.
    pub fn count(&self, statement: &str) -> usize {
        let queries = self.queries.lock().unwrap();
        queries.iter().filter(|q| q.query == statement).count()
    }

    /// Writes a row of shirudo.sbom_images as an INSERT does: the table
    /// keeps the row with the newest scanned_at, the later of two with
    /// the same.
    pub fn insert_image(&self, tenant: &str, row: Value) {
        let field = |name: &str| row[name].as_str().unwrap().to_string();
        let key = (
            tenant.to_string(),
            field("image_id"),
            field("image_version"),
            field("image_root"),
        );
        let mut images = self.images.lock().unwrap();
        let older = images
            .get(&key)
            .is_some_and(|held| held["scanned_at"].as_u64() > row["scanned_at"].as_u64());
        if !older {
            images.insert(key, row);
        }
    }

    /// The row jobs/sbom-scan writes for an image it read.
    pub fn scan(&self, tenant: &str, image: (&str, &str, &str), sha: &str, state: &str, at: u64) {
        let row = json!({
            "image_id": image.0, "image_version": image.1, "image_root": image.2,
            "sbom_format": "cyclonedx-json", "sbom_sha256": sha, "state": state,
            "built_at": 1_793_606_400u64, "db_version": "2026-11-02T00:00:00Z",
            "scanned_at": at,
        });
        self.insert_image(tenant, row);
    }

    /// A row of shirudo.sbom_vulns, of the scan at `at`.
    pub fn finding(&self, tenant: &str, sha: &str, at: u64, finding: (&str, &str, &str)) {
        self.vulns.lock().unwrap().push(json!({
            "tenant": tenant, "sbom_sha256": sha, "scanned_at": at,
            "vuln_id": finding.0, "package": finding.1, "installed": finding.2,
            "fixed": "", "severity": "HIGH",
        }));
    }

    /// The row a tenant has of an image.
    pub fn row(&self, tenant: &str, image: (&str, &str, &str)) -> Option<Value> {
        let key = (
            tenant.to_string(),
            image.0.to_string(),
            image.1.to_string(),
            image.2.to_string(),
        );
        self.images.lock().unwrap().get(&key).cloned()
    }

    fn key_of(q: &Query) -> ImageKey {
        let param = |name: &str| unescaped(&q.params[name]);
        (
            param("tenant"),
            param("id"),
            param("version"),
            param("root"),
        )
    }

    fn list_images(&self, q: &Query) -> String {
        let after = FakeSboms::key_of(q);
        let limit: usize = q.params["limit"].parse().unwrap();
        let images = self.images.lock().unwrap();
        let rows = images
            .iter()
            .filter(|(key, _)| key.0 == after.0 && **key > after)
            .take(limit)
            .map(|(_, row)| row.clone());
        lines(rows)
    }

    /// As the statement reads them: the rows of one scan of one SBOM
    /// after a pair, the first `limit` of them with those that share
    /// the last one's pair, each with the count of all that follow the
    /// pair.
    fn list_findings(&self, q: &Query) -> String {
        let param = |name: &str| unescaped(&q.params[name]);
        let (tenant, sha) = (param("tenant"), param("sha"));
        let scanned: u64 = q.params["scanned"].parse().unwrap();
        let after = (param("vuln"), param("package"));
        let limit: usize = q.params["limit"].parse().unwrap();
        let pair = |row: &Value| {
            let field = |name: &str| row[name].as_str().unwrap().to_string();
            (field("vuln_id"), field("package"))
        };
        let vulns = self.vulns.lock().unwrap();
        let mut rows: Vec<&Value> = vulns
            .iter()
            .filter(|row| row["tenant"] == tenant.as_str() && row["sbom_sha256"] == sha.as_str())
            .filter(|row| row["scanned_at"].as_u64() == Some(scanned) && pair(row) > after)
            .collect();
        // The rows of one pair in the order they were inserted, which
        // is no order the service may count on.
        rows.sort_by_key(|row| pair(row));
        let rest = rows.len();
        let last = rows.get(limit.saturating_sub(1)).map(|row| pair(row));
        let cut = rows
            .iter()
            .enumerate()
            .take_while(|(n, row)| *n < limit || Some(pair(row)) == last);
        lines(cut.map(|(_, row)| {
            json!({"vuln_id": row["vuln_id"], "package": row["package"],
                   "installed": row["installed"], "fixed": row["fixed"],
                   "severity": row["severity"], "rest": rest})
        }))
    }
}

impl Answers for FakeSboms {
    fn answer(&self, q: Query) -> (u16, String) {
        if self.down.load(Ordering::SeqCst) {
            return (503, "Code: 210. DB::NetException: down".into());
        }
        self.queries.lock().unwrap().push(q.clone());
        if *self.fail.lock().unwrap() == Some(q.query.as_str()) {
            return (
                500,
                "Code: 241. DB::Exception: Memory limit exceeded".into(),
            );
        }
        let text = match q.query.as_str() {
            store::GET_IMAGE => {
                let images = self.images.lock().unwrap();
                lines(images.get(&FakeSboms::key_of(&q)).cloned().into_iter())
            }
            store::LIST_IMAGES => self.list_images(&q),
            store::LIST_FINDINGS => self.list_findings(&q),
            store::PUT_PENDING => {
                let row: Value = serde_json::from_str(q.body.trim()).unwrap();
                let tenant = row["tenant"].as_str().unwrap().to_string();
                let mut row = row;
                row.as_object_mut().unwrap().remove("tenant");
                self.insert_image(&tenant, row);
                String::new()
            }
            store::DELETE_IMAGE => {
                self.images.lock().unwrap().remove(&FakeSboms::key_of(&q));
                String::new()
            }
            // A value in the text, or a statement the store does not
            // have.
            _ => return (400, "Code: 62. DB::Exception: Syntax error".into()),
        };
        (200, text)
    }
}

pub struct SbomOptions {
    pub burst: u32,
    pub command_timeout: Duration,
    /// The jobs that run at once.
    pub jobs: u32,
    /// The largest SBOM a put may carry.
    pub sbom_bytes: usize,
    /// The images and the findings an answer to a list holds.
    pub lists: (usize, usize),
    /// Run jobs/sbom-put and jobs/sbom-delete of tools/backend, with a
    /// stub for the ClickHouse client alone.
    pub real_jobs: bool,
    pub timeouts: server::Timeouts,
}

impl Default for SbomOptions {
    fn default() -> SbomOptions {
        SbomOptions {
            burst: 1000,
            command_timeout: Duration::from_secs(20),
            jobs: 2,
            sbom_bytes: 256 * 1024,
            lists: (256, 1024),
            real_jobs: false,
            timeouts: server::Timeouts::default(),
        }
    }
}

pub struct SbomHarness {
    /// A client of the service's listener.
    pub operators: Client,
    pub store: Arc<FakeSboms>,
    pub service: Arc<Service>,
    /// The service's clock, seconds since the epoch.
    pub clock: Arc<AtomicU64>,
    /// The issuer's keys: `ed` and `ec` in the service's key file.
    pub ed: SigningKey,
    pub ec: SigningKey,
    /// The stub jobs, their settings and their log, and the SBOM store
    /// under `store/`.
    pub dir: tempfile::TempDir,
    stop: watch::Sender<bool>,
    served: Option<tokio::task::JoinHandle<()>>,
}

/// A CycloneDX document, another one for each seed.
pub fn sbom(seed: u8) -> String {
    json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
           "components": [{"type": "library", "name": "openssl", "version": format!("3.5.{seed}")}]})
    .to_string()
}

/// The SHA-256 of bytes, as a row names an SBOM.
pub fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    enroll_server::hex::encode(&Sha256::digest(bytes))
}

impl SbomHarness {
    pub async fn start() -> SbomHarness {
        SbomHarness::start_with(SbomOptions::default()).await
    }

    /// A token may name any tenant: which tenants there are is the
    /// job's to say.
    pub async fn start_with(options: SbomOptions) -> SbomHarness {
        capture_log();
        let ed = SigningKey::generate_ed25519().unwrap();
        let ec = SigningKey::generate_p256().unwrap();
        let keys = Keys::parse(issuer::jwks(&[("ed", &ed), ("ec", &ec)]).as_bytes()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("store")).unwrap();
        let mut env: Vec<(OsString, OsString)> = Vec::new();
        let jobs_dir = if options.real_jobs {
            let client = manifest_dir().join("tests/stub-clickhouse-client.sh");
            env.push(("CLICKHOUSE_CLIENT".into(), client.into_os_string()));
            manifest_dir().join("../jobs")
        } else {
            // Links, not copies: a file written and at once executed
            // can fail with ETXTBSY while another test forks.
            for name in ["sbom-put", "sbom-delete"] {
                std::os::unix::fs::symlink(
                    manifest_dir().join("tests/stub-sbom-job.sh"),
                    dir.path().join(name),
                )
                .unwrap();
            }
            dir.path().to_path_buf()
        };
        let policy = json!({
            "limits": {"per_ip_burst": options.burst, "per_ip_per_minute": 1,
                       "jobs": options.jobs, "sbom_bytes": options.sbom_bytes,
                       "list_images": options.lists.0, "list_findings": options.lists.1},
            "tokens": {"issuer": ISSUER, "audience": AUDIENCE, "keys_file": "/unused",
                       "max_lifetime_s": 3600, "leeway_s": 60},
            "store": format!("file://{}/store", dir.path().display()),
            "jobs_dir": jobs_dir,
        });
        let policy = Policy::parse(policy.to_string().as_bytes()).unwrap();
        let runner = Shirudo::new(Setup {
            program: PathBuf::new(),
            slots: options.jobs,
            timeout: options.command_timeout,
            env,
            stderr_max: 2048,
            scratch: "sbom-server-",
        });
        let jobs = Jobs::new(runner, &jobs_dir, &policy.store);

        let store = Arc::new(FakeSboms::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(serve_clickhouse(store.clone(), listener));
        let clickhouse = ClickHouse::new(
            &url,
            Some("sboms".into()),
            Some("s3cret-key".to_string().into()),
            None,
        )
        .unwrap();

        let clock = Arc::new(AtomicU64::new(START));
        let now = clock.clone();
        let service = Arc::new(Service::new(
            policy,
            keys,
            clickhouse,
            jobs,
            Arc::new(move || now.load(Ordering::SeqCst)),
        ));

        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["sbom.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let tls =
            server::tls_config(cert.pem().as_bytes(), key.serialize_pem().as_bytes()).unwrap();
        let (stop, _) = watch::channel(false);
        let mut stopping = stop.subscribe();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let operators = Client {
            addr: listener.local_addr().unwrap(),
            name: "sbom.test",
            cert: cert.der().clone(),
        };
        let served = tokio::spawn(server::serve(
            listener,
            tls,
            Arc::new(OperatorApi(service.clone())),
            options.timeouts,
            async move {
                let _ = stopping.changed().await;
            },
        ));
        SbomHarness {
            operators,
            store,
            service,
            clock,
            ed,
            ec,
            dir,
            stop,
            served: Some(served),
        }
    }

    /// Writes the stub jobs' settings, the lines of `settings`, as
    /// `STUB_JOB_FAIL=sbom-put`.
    pub fn stub(&self, settings: &str) {
        // Whole at once: a job may be reading it.
        let next = self.dir.path().join("stub.env.next");
        std::fs::write(&next, format!("{settings}\n")).unwrap();
        std::fs::rename(next, self.dir.path().join("stub.env")).unwrap();
    }

    /// The runs of the stub jobs so far, one a line.
    pub fn runs(&self) -> Vec<String> {
        let log = std::fs::read_to_string(self.dir.path().join("jobs.log")).unwrap_or_default();
        log.lines().map(str::to_string).collect()
    }

    /// The environment the last stub job ran in, one variable a line.
    pub fn job_env(&self) -> Vec<String> {
        let env = std::fs::read_to_string(self.dir.path().join("job.env")).unwrap();
        env.lines().map(str::to_string).collect()
    }

    /// A file of the store, under `<tenant>/<id>/<version>/<root or ->`.
    pub fn stored(&self, image: &str, file: &str) -> Option<Vec<u8>> {
        std::fs::read(self.dir.path().join("store").join(image).join(file)).ok()
    }

    /// Stops the listener as SIGTERM would and waits for it.
    pub async fn stop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(served) = self.served.take() {
            served.await.unwrap();
        }
    }

    /// The claims the issuer gives an operator of a tenant at the
    /// service's time, for ten minutes.
    pub fn claims(&self, tenant: &str, operator: &str) -> Value {
        let now = self.clock.load(Ordering::SeqCst);
        issuer::claims(ISSUER, AUDIENCE, tenant, operator, now, 600)
    }

    /// A token the service accepts.
    pub fn token(&self, tenant: &str, operator: &str) -> String {
        self.ed.token("ed", &self.claims(tenant, operator))
    }

    /// An operator's call under a token, or under none.
    pub async fn call(
        &self,
        token: Option<&str>,
        method: &str,
        path: &str,
        body: impl Into<Vec<u8>>,
    ) -> Replied {
        self.operators.call(token, method, path, body).await
    }

    /// An operator's call under a good token of a tenant. Returns the
    /// status and the reply as JSON, or as a string when it is text.
    pub async fn as_tenant(
        &self,
        tenant: &str,
        method: &str,
        path: &str,
        body: impl Into<Vec<u8>>,
    ) -> (u16, Value) {
        let token = self.token(tenant, &format!("{tenant}-operator"));
        self.call(Some(&token), method, path, body)
            .await
            .json_or_text()
    }

    /// Stores an SBOM for an image of acme without a root and returns
    /// the reply's document.
    pub async fn put(&self, id: &str, version: &str, seed: u8) -> Value {
        let path = format!("/v1/sboms/{id}/{version}");
        let (status, reply) = self.as_tenant("acme", "PUT", &path, sbom(seed)).await;
        assert_eq!(status, 200, "{reply}");
        reply
    }
}

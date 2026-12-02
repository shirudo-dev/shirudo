// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The upatch service in-process behind its listener, a fake of
//! ClickHouse that keeps the service's tables in memory, and a stand-in
//! for the token issuer.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use enroll_server::clickhouse::ClickHouse;
use enroll_server::server;
use enroll_server::tree::issuer::{self, SigningKey};
use enroll_server::tree::jwt::Keys;
use enroll_server::upatch::policy::Policy;
use enroll_server::upatch::service::{OperatorApi, Service};
use enroll_server::upatch::store;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;

use super::tree::line;
use super::{Answers, Client, Query, Replied, capture_log, serve_clickhouse};

pub const ISSUER: &str = "https://issuer.test";
pub const AUDIENCE: &str = "shirudo-upatch";
pub const START: u64 = 1_800_000_000;
pub const REGISTRY: &str = "registry.test";

/// A row of shirudo.shield_catalog without the three names it is kept
/// under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub package: String,
    pub version: String,
    /// 64 hex digits, as the table has it.
    pub digest: String,
    pub fixes: Vec<String>,
    pub selector: String,
    pub description: String,
    pub removed: bool,
    pub by: String,
    /// The order the rows were put in, for put_at.
    pub put: u64,
}

/// ClickHouse's HTTP interface from memory: the newest row of every
/// tenant, reference and id, as FINAL reads the catalog, and the
/// change log. It takes the service's statements and no other text.
#[derive(Default)]
pub struct FakeCatalog {
    pub rows: Mutex<BTreeMap<(String, String, String), Row>>,
    /// The rows of shirudo.upatch_changes, in order.
    pub changes: Mutex<Vec<Value>>,
    pub queries: Mutex<Vec<Query>>,
    /// Answer every query with an error.
    pub down: AtomicBool,
    /// Answer this statement with an error.
    pub fail: Mutex<Option<&'static str>>,
    puts: AtomicU64,
}

/// A parameter as the service meant it: ClickHouse reads `\\`, `\t`
/// and `\n` in a parameter's value.
fn unescaped(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('0') => out.push('\0'),
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// The strings of an Array(String) parameter, `['a','b']`.
fn array(text: &str) -> Vec<String> {
    let inner = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .expect("not an array parameter");
    inner
        .split(',')
        .filter(|item| !item.is_empty())
        .map(|item| {
            let item = item.strip_prefix('\'').and_then(|s| s.strip_suffix('\''));
            item.expect("not a quoted string").to_string()
        })
        .collect()
}

impl FakeCatalog {
    /// How many statements of this text arrived.
    pub fn count(&self, statement: &str) -> usize {
        let queries = self.queries.lock().unwrap();
        queries.iter().filter(|q| q.query == statement).count()
    }

    /// The change log as (tenant, operator, action, tree_id, upatch,
    /// value).
    pub fn log(&self) -> Vec<(String, String, String, String, String, Value)> {
        let field = |row: &Value, name: &str| row[name].as_str().unwrap().to_string();
        self.changes
            .lock()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    field(row, "tenant"),
                    field(row, "operator"),
                    field(row, "action"),
                    field(row, "tree_id"),
                    field(row, "upatch"),
                    serde_json::from_str(row["value"].as_str().unwrap()).unwrap(),
                )
            })
            .collect()
    }

    /// The live rows of a tenant, by id and version.
    fn live(&self, tenant: &str) -> Vec<(String, String, Row)> {
        let rows = self.rows.lock().unwrap();
        let mut live: Vec<(String, String, Row)> = rows
            .iter()
            .filter(|((of, _, _), row)| of == tenant && !row.removed)
            .map(|((_, reference, id), row)| (id.clone(), reference.clone(), row.clone()))
            .collect();
        live.sort_by(|a, b| (&a.0, &a.2.version).cmp(&(&b.0, &b.2.version)));
        live
    }

    fn row((id, reference, row): &(String, String, Row)) -> String {
        line(json!({
            "reference": reference, "id": id, "package": row.package,
            "version": row.version, "manifest_digest": row.digest, "fixes": row.fixes,
            "selector": row.selector, "description": row.description,
        }))
    }

    fn select(&self, q: &Query) -> Option<String> {
        let param = |name: &str| unescaped(&q.params[name]);
        let of_id = || {
            let mut live = self.live(&param("tenant"));
            live.retain(|(id, _, _)| *id == param("id"));
            live
        };
        let text = match q.query.as_str() {
            store::GET_NEWEST => of_id()
                .iter()
                .max_by_key(|(_, reference, row)| (row.put, reference.clone()))
                .map(Self::row)
                .unwrap_or_default(),
            store::GET_VERSION => of_id()
                .iter()
                .filter(|(_, _, row)| row.version == param("version"))
                .take(2)
                .map(Self::row)
                .collect(),
            store::TWO_VERSIONS => of_id().iter().take(2).map(Self::row).collect(),
            store::LIST_UPATCHES => {
                let limit: usize = param("limit").parse().unwrap();
                let after = (param("id"), param("version"));
                self.live(&param("tenant"))
                    .iter()
                    .filter(|(id, _, row)| (id, &row.version) > (&after.0, &after.1))
                    .take(limit)
                    .map(Self::row)
                    .collect()
            }
            _ => return None,
        };
        Some(text)
    }

    fn put(&self, q: &Query) {
        let param = |name: &str| unescaped(&q.params[name]);
        let key = (param("tenant"), param("reference"), param("id"));
        let row = Row {
            package: param("package"),
            version: param("version"),
            digest: param("digest"),
            fixes: array(&param("fixes")),
            selector: param("selector"),
            description: param("description"),
            removed: param("removed") == "1",
            by: param("by"),
            put: self.puts.fetch_add(1, Ordering::SeqCst),
        };
        self.rows.lock().unwrap().insert(key, row);
    }
}

impl Answers for FakeCatalog {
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
        if let Some(text) = self.select(&q) {
            return (200, text);
        }
        match q.query.as_str() {
            store::PUT_UPATCH => self.put(&q),
            store::LOG_CHANGE => {
                let param = |name: &str| unescaped(&q.params[name]);
                self.changes.lock().unwrap().push(json!({
                    "tenant": param("tenant"), "operator": param("by"),
                    "action": param("action"), "tree_id": param("tree_id"),
                    "upatch": param("upatch"), "value": param("value"),
                }));
            }
            // A value in the text, or a statement the service lacks.
            _ => return (400, "Code: 62. DB::Exception: Syntax error".into()),
        }
        (200, String::new())
    }
}

pub struct UpatchOptions {
    pub burst: u32,
    pub timeouts: server::Timeouts,
}

impl Default for UpatchOptions {
    fn default() -> UpatchOptions {
        UpatchOptions {
            burst: 1000,
            timeouts: server::Timeouts::default(),
        }
    }
}

pub struct UpatchHarness {
    /// A client of the service's listener.
    pub operators: Client,
    pub store: Arc<FakeCatalog>,
    pub service: Arc<Service>,
    /// The service's clock, seconds since the epoch.
    pub clock: Arc<AtomicU64>,
    /// The issuer's keys: `ed` and `ec` in the service's key file.
    pub ed: SigningKey,
    pub ec: SigningKey,
    stop: watch::Sender<bool>,
    served: Option<tokio::task::JoinHandle<()>>,
}

/// A manifest digest from a seed.
pub fn digest(seed: u8) -> String {
    format!("sha256:{}", format!("{seed:02x}").repeat(32))
}

/// Where the tenant acme has a package: under its namespace.
pub fn reference(package: &str, version: &str) -> String {
    format!("oci://{REGISTRY}/acme/{package}:{version}")
}

/// The least body of a put: where a version is and its manifest.
pub fn upatch_body(reference: &str, seed: u8) -> Value {
    json!({"schema": "shirudo.upatch.record/1", "reference": reference,
           "manifest_digest": digest(seed)})
}

impl UpatchHarness {
    pub async fn start() -> UpatchHarness {
        UpatchHarness::start_with(UpatchOptions::default()).await
    }

    /// The tenants acme and globex have a namespace. A token may name
    /// any tenant.
    pub async fn start_with(options: UpatchOptions) -> UpatchHarness {
        capture_log();
        let ed = SigningKey::generate_ed25519().unwrap();
        let ec = SigningKey::generate_p256().unwrap();
        let keys = Keys::parse(issuer::jwks(&[("ed", &ed), ("ec", &ec)]).as_bytes()).unwrap();
        let policy = json!({
            "limits": {"per_ip_burst": options.burst, "per_ip_per_minute": 1},
            "tokens": {"issuer": ISSUER, "audience": AUDIENCE, "keys_file": "/unused",
                       "max_lifetime_s": 3600, "leeway_s": 60},
            "registry": REGISTRY,
            "tenants": {"acme": {"namespace": "acme"},
                        "globex": {"namespace": "customers/globex"}},
        });
        let policy = Policy::parse(policy.to_string().as_bytes()).unwrap();

        let store = Arc::new(FakeCatalog::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(serve_clickhouse(store.clone(), listener));
        let clickhouse = ClickHouse::new(
            &url,
            Some("upatches".into()),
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
            Arc::new(move || now.load(Ordering::SeqCst)),
        ));

        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["upatch.test".to_string()])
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
            name: "upatch.test",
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
        UpatchHarness {
            operators,
            store,
            service,
            clock,
            ed,
            ec,
            stop,
            served: Some(served),
        }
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
        let bearer = token.map(|token| format!("Bearer {token}"));
        let headers: Vec<(&str, &str)> = bearer
            .iter()
            .map(|value| ("Authorization", value.as_str()))
            .collect();
        self.operators.request(method, path, &headers, body).await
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
        let answer = self.call(Some(&token), method, path, body).await;
        let text = String::from_utf8(answer.body).unwrap();
        let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        (answer.status, value)
    }

    /// Puts a version of a upatch for the tenant acme, which must pass.
    pub async fn put(&self, id: &str, version: &str, seed: u8) -> Value {
        let body = upatch_body(&reference(id, version), seed).to_string();
        let (status, reply) = self
            .as_tenant("acme", "PUT", &format!("/v1/upatches/{id}"), body)
            .await;
        assert_eq!(status, 200, "{id} {version}: {reply}");
        reply
    }
}
